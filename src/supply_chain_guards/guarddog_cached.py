#!/usr/bin/env python3
"""GuardDog cache wrapper, with a verdict GuardDog itself does not provide.

Drop-in replacement for `guarddog pypi verify <requirements-file>` that
caches per-package results so unchanged versions are not re-scanned, and
that decides pass/fail on evidence rather than on an exit code.

Nothing is dropped
------------------
A lock holds more than PyPI releases. A git source is fetched at its locked
commit and its checkout scanned (`gitsource`). An archive or a path cannot be
scanned, and a line may not be understood: each is INCOMPLETE and named. Only
the repository's own packages are left out, and only `uv.lock` (`--lock`) says
which those are. `sources` says what each line is and the identity it goes by,
which is what "a package" means below wherever it is not from PyPI.

A pin is scanned only when the lock takes it from PyPI: the same name and
version from another index, or from another file, is other code (`sources`).
Without `--lock` nothing says which, and the run says so.

PyPI's metadata rules (typosquatting, metadata_mismatch and others) need a
PyPI release, so they do not run on a git source, and every run says so.

Why not the exit code
---------------------
`guarddog pypi scan` exits 0 whether it found nothing, found three
malicious indicators, or never managed to download the package at all.
Nonzero means only that GuardDog was *called* wrong. Gating on it lets a
scan that never ran count as a pass, which is the one failure a
supply-chain gate must not have. So this wrapper scans with
`--output-format=json` and derives its own verdict from two fields:

* `errors` — rules that did not run. Non-empty means the package was not
  fully checked, which is reported as INCOMPLETE and never as a pass.
  "Not checked" and "no problems found" are different states.
* `risks` — GuardDog's correlated findings, each carrying a severity.
  A risk at `BLOCKING_SEVERITY` or above fails the gate; the rest are
  advisory, because ordinary packages trip the noisier heuristics all the
  time (tqdm scores 7.2/10 for an api.telegram.org URL in a file called
  `contrib/telegram.py`).

Not on rule names
-----------------
The gate used to block on a list of seven rule names. GuardDog 3 renamed
every rule onto a new `capability-*`/`threat-*` taxonomy, none of the
seven survived, and the gate went inert — matching nothing, blocking
nothing, announcing nothing. Severity is a three-value vocabulary that
GuardDog derives for us and does not churn.

The same failure must not be possible twice, so **anything this wrapper
does not understand blocks rather than passes**: an unrecognised severity
is treated as blocking, and a report whose `risks` is missing, is not a
list or holds anything but objects is INCOMPLETE rather than clean. A gate
that stops understanding its input has to say so. Whichever field a report is
refused for, the risks in it that can be read are kept and shown, so that
waiving the refusal, where it can be waived, does not clear one that blocks.

The verdict is computed when an entry is read, not when it is written, so
changing `BLOCKING_SEVERITY` or accepting a finding re-decides every
cached package without re-scanning anything.

The shared cache
----------------
A scan result is a fact about code — package X at version Y, or a git commit,
judged by GuardDog Z — not a fact about any one project, so results are cached in
`$XDG_CACHE_HOME/guarddog-cached/cache.json` and every project on the
machine reuses every other project's scans. Only an absolute
`$XDG_CACHE_HOME` is used; otherwise it is `~/.cache`. This module lives in
supply-chain-guards, installed once per machine with `uv tool install`, so a
project gets the wrapper without copying a script into its own `scripts/`
and without depending on a library whose upgrades the wrapper vets.

Being shared is what makes the cache worth having and is also the source
of everything careful about it: entries are keyed on the identity of what was
scanned and on the GuardDog version (for a PyPI release: name, version,
guarddog_version); a save re-reads and merges under an
exclusive lock; and the file is replaced by rename.

**Only complete scans are cached.** A scan that reported `errors` is
re-run next time rather than frozen (with one exception: that a commit holds a
submodule, LFS content or a link out of itself is a fact about the commit, and
a finished scan of the rest of it is kept) — a transient network failure should
heal itself, and a permanent one should keep saying so. A scan that never
returns at all is one of those transient failures, so each one is given
`SCAN_TIMEOUT_SECONDS` and then killed: a sweep that blocks forever on a
dead socket reports nothing, caches nothing and heals nothing.

A cached entry that cannot be judged, because the file was damaged or
edited by hand, counts as not cached: its package is scanned again.

Raw reports
-----------
`reports/` beside the cache keeps GuardDog's report in full, one file per
cache entry, named after the same key.

A cache entry is a summary built for the gate: it drops `results` and
`threat_code`, so it can say *that*
`threat-runtime-obfuscation-steganography` matched, and where, but not
*what* it matched. That is the one thing a human waiving a finding needs
to see. The first waiver reviewed on this machine turned entirely on it —
the matched text was the literal string `eval(`, occurring inside the word
`Retrieval(`, which makes the finding a rule defect rather than a
judgement call. From a cache entry alone that is unknowable.

This wrapper writes a report only when the scan completed, mirroring the
rule for the cache: it never stores a report for a scan that failed. It is
replaced by rename like the cache, but needs no lock: it is one file per
key, and two projects scanning the same package version write reports on the
same code. Keys are sanitised before use as filenames — `parse_requirements`
constrains a package name but not a version, and a cache that names files
after its input must not let that input choose the path.

Reports can also arrive from outside, imported from an earlier sweep, so
the directory may hold reports for versions the cache has no entry for.
Nothing requires the two to be in step: the cache drives the gate and the
reports are read by people.

A report is not always from the scan a package is judged on: one is left
when the cache is lost and the next scan fails, or when a new report cannot
be stored. So where the sweep points at a report it reads the time of the scan
in it, and says when that is not the time in the entry.

The reports are an audit trail, not an input to the verdict. The sweep reads
one only to say which scan it is from, and nothing in it reaches the verdict,
so deleting the directory costs the evidence and never the gate.

Accepted findings
-----------------
`accepted.json`, beside the cache, waives named rules for one identity
machine-wide: a PyPI package version, a git commit, or another index's files. The key does not include
the GuardDog version, since the decision is about the code and that has not
changed; a *new* version or commit is never covered by an old waiver. A
directory's key holds only its relative path, so its waiver accepts that path
in any repository, whatever is there.

A rule can also say that something was not scanned. Waiving one does not make
it clean: it is named on every run as accepted without being scanned. Where
there is no exact thing to accept, or fetching it is unsafe, or running again
may read it (a failed fetch, a git scan that did not finish), or the scanner
cannot reach what was written, or a commit holds more than is checked out, the
rule cannot be waived at all (`NOT_WAIVABLE`).

A file is used only if its `schema` is `ACCEPTED_SCHEMA`: one with another, or
with none, waives nothing, since its records may not mean what they would here.
The run says so of that file and of any other it cannot use, and what it finds
wrong. That fails no sweep by itself, and the file is left as it is.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from packaging.utils import canonicalize_version

from supply_chain_guards import gitsource, sources
from supply_chain_guards.sources import parse_requirements

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows has no flock
    fcntl = None

LEGACY_CACHE_NAME = ".guarddog-cache.json"

#: Bumped when the on-disk shape changes. Schemas 1 and 2 stored GuardDog's
#: human-readable text and no structured verdict, so they cannot answer the
#: question the gate asks — "did this scan actually complete?". Schema 3
#: stored matched rule *names*, which GuardDog 3 renamed wholesale. All three
#: are discarded rather than guessed at.
CACHE_SCHEMA = 4

ACCEPTED_SCHEMA = 1

#: Risk severities GuardDog can attach to a correlated risk, weakest first.
#:
#: This replaces a hand-curated list of rule names. GuardDog 3 renamed all 61
#: of its rules onto a new `capability-*`/`threat-*` taxonomy and not one of
#: the seven names the gate blocked on still existed, so the gate matched
#: nothing and passed everything — inert, and silent about it. Severity is a
#: three-value vocabulary that GuardDog derives *for* us, and it survives
#: rules being added, renamed or re-tuned.
#:
#: A risk's severity is its threat rule's severity, downgraded one level when
#: the correlating capability is in another file and two when it is in another
#: category. So `high` means a high-severity rule that either stands alone —
#: install-time, or specific enough to be malware-only — or correlates inside
#: a single file.
RISK_SEVERITIES = ("low", "medium", "high")

#: Risks at or above this severity fail the gate; the rest are advisory.
BLOCKING_SEVERITY = "high"

CLEAN = "clean"
ADVISORY = "advisory"
BLOCKED = "blocked"
INCOMPLETE = "incomplete"
#: Nothing found, but only because a person accepted that something is unread.
ACCEPTED = "accepted"

#: Rules that did not run which no waiver clears.
NOT_WAIVABLE = frozenset({
    sources.UNIDENTIFIED, sources.NOT_UNDERSTOOD, sources.REFUSED, gitsource.FETCH_FAILED,
    gitsource.SCAN_INCOMPLETE, gitsource.OUT_OF_REACH, gitsource.TOO_LARGE,
})

#: Rules that say some code was not read at all.
NOT_SCANNED = frozenset({
    sources.UNREADABLE, gitsource.ACCESS_REFUSED, *gitsource.CONTENT_NOT_SCANNED,
})

METADATA_NOTE = ("  · git source: PyPI's metadata rules (typosquatting, metadata_mismatch "
                 "and the others) did not run")

#: `errors` is the field the whole verdict rests on: it is what distinguishes
#: "checked and found nothing" from "never checked". Its *absence* is treated
#: as a scan failure rather than as emptiness — otherwise a future GuardDog
#: that renamed it would make every package on the machine read as clean,
#: which is the exit-code trap one level up.
#:
#: `risks` is required on the same terms and for the same reason: a completed
#: scan that reports no `risks` at all, or puts something in it that is not an
#: object, is a report this wrapper cannot read, not a clean package. That is
#: what stops a future rename from repeating the silent-inert-gate failure.
#: Only a failed scan may lack it, and then `results` is missing too.
#:
#: `results` is deliberately not in either category. GuardDog omits it
#: entirely from a report whose scan failed, so requiring it unconditionally
#: turns a legible failure into "unrecognised report shape" and discards the
#: real message. It is required only when nothing else explains its absence.
ERRORS_KEY = "errors"
RESULTS_KEY = "results"
RISKS_KEY = "risks"

#: Fields kept from each risk. `threat_code` is dropped: it is a multi-line
#: source excerpt, and this cache is machine-wide and long-lived. The rule,
#: the location and the description are enough to *report* a finding; the
#: excerpt needed to *review* one is in the raw report beside the cache.
RISK_FIELDS = (
    "name", "category", "severity", "mitre_tactics", "threat_rule",
    "threat_description", "threat_location", "file_path",
)

#: Ran out of time before scanning everything. Distinct from 1 (something
#: actually failed the gate) so a caller can tell "not finished" from "no".
EXIT_UNFINISHED = 75

#: Wall-clock limit for one `guarddog pypi scan`, in seconds.
#:
#: GuardDog's `repository_integrity_mismatch` rule clones the upstream repo to
#: compare it against the PyPI tarball, and calls `pygit2.clone_repository`
#: with no timeout and no depth limit. When such a clone's connection dies
#: without a FIN or RST — a NAT table dropping a long transfer, a changed
#: route — the call blocks in `recv()` on a socket the kernel has no reason to
#: time out: with nothing queued to send, TCP never retransmits and so never
#: discovers the peer is gone. Seen as an 82-minute stall on `docling`, with
#: four seconds of CPU, a half-written pack file, and an ESTABLISHED socket
#: with no timers armed. The same package scanned in 138 seconds on the retry.
#:
#: `--time-budget` cannot cover this; it bounds when a scan *starts*. Only a
#: per-scan limit bounds when one ends.
#:
#: The default is deliberately loose. Real scans on one machine ranged from
#: 3 seconds (`orjson`) to 210 (`langchain-openrouter`), so this leaves better
#: than 4x headroom for a slow day. Cutting a live scan short costs an
#: INCOMPLETE that blocks the gate, which is the more expensive mistake.
SCAN_TIMEOUT_SECONDS = 900.0

#: Wall-clock limit for `guarddog --version`, in seconds.
#:
#: Its own constant rather than a share of `SCAN_TIMEOUT_SECONDS`, because the
#: two bound different things. A scan fetches an artifact and may clone a
#: repository; this reads a string out of a local process. Measured at 0.45s
#: across three runs on this machine, so 60 leaves well over two orders of
#: magnitude of headroom while still bounding a wedged interpreter.
VERSION_TIMEOUT_SECONDS = 60.0


# --- locations -----------------------------------------------------------

def cache_path() -> Path:
    """Location of the shared cache: in XDG_CACHE_HOME only if that is absolute.

    A relative value, an unexpanded `~` included, would be resolved against the
    working directory, which is the repository being scanned. That repository
    could then supply its own waivers, scan results and reports. The XDG
    specification says to ignore such a value.
    """
    xdg = os.environ.get("XDG_CACHE_HOME", "")
    base = Path(xdg) if os.path.isabs(xdg) else Path.home() / ".cache"
    return base / "guarddog-cached" / "cache.json"


def accepted_path() -> Path:
    return cache_path().parent / "accepted.json"


def reports_dir() -> Path:
    return cache_path().parent / "reports"


def entry_key(name: str, version: str | None, guarddog_version: str) -> str:
    """The identity and the GuardDog a scan result depends on, as one cache key.

    A PyPI release is given as its name and version; anything else is given as
    its whole identity, with no version.
    """
    return f"{waiver_key(name, version)}@{guarddog_version}"


#: Everything outside this set is replaced before a key becomes a filename.
#: A registry pin's name is `[A-Za-z0-9][A-Za-z0-9._-]*`, but a line
#: accepts any run of non-space, non-`;` characters as the *version* — which
#: admits `/` and `..`. The requirements file is untrusted input to this
#: extent: it is generated by `uv export`, but a wrapper that writes files
#: named after whatever it parsed should not depend on that.
_UNSAFE_IN_FILENAME = re.compile(r"[^A-Za-z0-9._@=+-]")


#: Longer than any filename may be, less room for the suffixes added to one.
_LONGEST_STEM = 200


def report_path(name: str, version: str | None, guarddog_version: str) -> Path:
    """Where the raw report for one cache entry lives.

    The filename is the cache key, so a human reading the cache can find the
    evidence for any entry without a lookup table.
    """
    key = entry_key(name, version, guarddog_version)
    safe = _UNSAFE_IN_FILENAME.sub("_", key)
    if safe != key or len(safe) > _LONGEST_STEM:
        # The substitution is many-to-one, so two distinct keys could land on
        # one filename and a report could describe the wrong package. Only
        # ordinary keys keep a filename that reads like the key; anything that
        # had to be rewritten pays for a disambiguator.
        safe = f"{safe[:_LONGEST_STEM]}.{hashlib.sha256(key.encode()).hexdigest()[:12]}"
    return reports_dir() / f"{safe}.json"


def waiver_key(name: str, version: str | None = None) -> str:
    """Waivers deliberately omit the GuardDog version — see module docstring."""
    return name if version is None else f"{name}=={version}"


# --- the cache -----------------------------------------------------------

def _empty_cache() -> dict:
    return {"schema": CACHE_SCHEMA, "entries": {}}


@contextmanager
def _cache_lock() -> Iterator[None]:
    """Serialise read-merge-write across projects.

    The lock is held on a sidecar file rather than on the cache itself:
    the cache is replaced by rename, so a lock taken on its inode would
    not be seen by whoever opens the path next.
    """
    if fcntl is None:  # pragma: no cover - Windows
        yield
        return

    path = cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path.parent / (path.name + ".lock"), "w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def load_cache() -> dict:
    """Read the shared cache, or start fresh if it is unusable or stale."""
    path = cache_path()
    if not path.exists():
        return _empty_cache()
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return _empty_cache()
    if not isinstance(data, dict) or data.get("schema") != CACHE_SCHEMA:
        return _empty_cache()
    if not isinstance(data.get("entries"), dict):
        return _empty_cache()
    return data


def _write_json_atomically(path: Path, data: dict) -> None:
    """Replace a file by rename, so no reader ever sees a partial one."""
    path.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def save_cache(cache: dict) -> None:
    """Merge this run's entries into the shared cache and replace it.

    Re-reads from disk under the lock before writing. Another project may
    have added entries since this run loaded the cache, and writing our
    in-memory copy wholesale would silently delete them — which is the
    one thing a cache shared between projects must not do.

    Entries scanned by this run win on conflict, and are merged back into
    `cache` in place so that a long run picks up what other projects
    finish while it is still going. In place, not by rebinding: the
    caller holds a reference to `cache["entries"]`.

    A damaged entry is the exception. This run only loaded it, so it gives
    way to a good one that another project has saved since.
    """
    with _cache_lock():
        for key, entry in load_cache()["entries"].items():
            cache["entries"].setdefault(key, entry)
            if entry_problem(cache["entries"][key]) and not entry_problem(entry):
                cache["entries"][key] = entry
        _write_json_atomically(cache_path(), cache)


def discard_legacy_cache() -> bool:
    """Remove a pre-packaging `.guarddog-cache.json` from the working directory.

    Its entries are not carried over: they predate structured results, so
    nothing in them says whether a scan completed. Re-scanning is the only
    honest way to find out.
    """
    legacy = Path.cwd() / LEGACY_CACHE_NAME
    if not legacy.is_file():
        return False
    legacy.unlink(missing_ok=True)
    return True


# --- raw reports ---------------------------------------------------------

#: Provenance added to a stored report, under one namespaced key so it cannot
#: collide with a field GuardDog adds later. GuardDog's own report names the
#: package it resolved; this records what was *asked for*, which is what the
#: cache key is built from and what a waiver is written against.
REPORT_PROVENANCE_KEY = "_guarddog_cached"


def save_report(name: str, version: str | None, guarddog_version: str, report: dict,
                scanned_at: str, scanned_version: str | None = None,
                package: str | None = None) -> Path:
    """Keep GuardDog's full report beside the cache entry that summarises it.

    Written for completed scans only. A report and the cache entry of its key
    can still come apart, and either can be there without the other, so the
    sweep compares their times before it calls them one scan's. No lock is
    taken: unlike the cache this is one file per key, not a shared document, and
    two projects scanning the same package version write reports on the same
    code.

    Best-effort. The report is evidence for a human, never an input to the
    verdict, so failing to store it must not fail a scan that succeeded.
    """
    path = report_path(name, version, guarddog_version)
    stored = dict(report)
    stored[REPORT_PROVENANCE_KEY] = {
        "package": package or name,
        "version": version,
        "guarddog_version": guarddog_version,
        "cache_key": entry_key(name, version, guarddog_version),
        # The same string the cache entry carries, not a second reading of
        # the clock: by it the sweep tells a scan's own report from another's.
        "scanned_at": scanned_at,
    }
    if scanned_version is not None:
        # Filed under the version the lock asked for, but the bytes GuardDog
        # judged were fetched under another string. Say so here, or the
        # report silently claims to describe a release PyPI does not have.
        stored[REPORT_PROVENANCE_KEY]["scanned_version"] = scanned_version
    try:
        _write_json_atomically(path, stored)
    except OSError as exc:
        print(f"  · could not store the raw report ({exc})", file=sys.stderr, flush=True)
    return path


def _scan_time(value: object) -> datetime | None:
    """A `scanned_at` as a time, or None for anything but a time with a UTC offset."""
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    return None if when.utcoffset() is None else when


def _report_scan_time(path: Path) -> datetime | None:
    """When the scan a stored report is from ran, or None if that cannot be told.

    Reports can be imported from outside, so nothing of the file is assumed.
    """
    try:
        if not path.is_file():  # a pipe or a device could hold the sweep for ever
            return None
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    provenance = report.get(REPORT_PROVENANCE_KEY) if isinstance(report, dict) else None
    if not isinstance(provenance, dict):
        return None
    return _scan_time(provenance.get("scanned_at"))


def _matched_code(report: Path, scanned_at: object) -> str:
    """The line that points at a report, for an entry scanned at `scanned_at`.

    It says so unless the report's time is the entry's. `scanned_at` is kept to
    the second, so two scans in the same second look like one; that is accepted.
    """
    report_time = _report_scan_time(report)
    if report_time is None:
        return f"matched code (from an unknown scan): {report}"
    if report_time != _scan_time(scanned_at):
        # The parsed time, never the stored text: a string that parses can still
        # hold any character between its date and its time, an ESC included.
        return (f"matched code (from another scan, "
                f"{report_time.isoformat(timespec='seconds')}): {report}")
    return f"matched code: {report}"


# --- accepted findings ---------------------------------------------------

def _ignored(reason: str) -> dict:
    """A waiver file that is there and waives nothing, and why."""
    return {"accepted": {}, "ignored": reason}


def load_accepted() -> dict:
    """The waivers in `accepted.json`, under `accepted`.

    `ignored` is None, unless there is a file and nothing in it can be used:
    then it says why, so that the run can tell that from having no file.
    """
    path = accepted_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if path.is_symlink():
            return _ignored("it is a link to a file that is not there")
        return {"accepted": {}, "ignored": None}
    except OSError as exc:
        return _ignored(f"it cannot be read ({exc.strerror})")
    except UnicodeDecodeError:
        return _ignored("it is not UTF-8 text")
    except ValueError as exc:
        return _ignored(f"it is not JSON ({exc})")
    except RecursionError:
        return _ignored("it is nested too deeply to read")
    if not isinstance(data, dict):
        return _ignored("it is not a JSON object")
    # Before the shape: another schema may well have another one.
    if data.get("schema") != ACCEPTED_SCHEMA:
        found = (f'its "schema" is {json.dumps(data["schema"])}' if "schema" in data
                 else 'it has no "schema"')
        return _ignored(f"{found}, and {ACCEPTED_SCHEMA} is expected")
    if not isinstance(data.get("accepted"), dict):
        return _ignored('it has no "accepted" object')
    return {"accepted": data["accepted"], "ignored": None}


def waived_rules(accepted: dict, name: str, version: str | None = None) -> set[str]:
    """Rules a human has accepted for exactly this identity."""
    record = accepted["accepted"].get(waiver_key(name, version))
    if not isinstance(record, dict):
        return set()
    rules = record.get("rules")
    return set(rules) if isinstance(rules, list) else set()


# --- scanning and verdicts ----------------------------------------------

def get_guarddog_version(timeout: float | None = VERSION_TIMEOUT_SECONDS) -> str:
    """The GuardDog version every cache key and ledger entry is stamped with.

    Bounded for the same reason `_scan_once` is, though not against the same
    hazard: this call touches no network, so it cannot stall on a dead socket.
    What it can do is inherit a broken interpreter — GuardDog's own sandbox
    denied `/dev/urandom` to python-build-standalone builds, which killed the
    process before `main()` — and a wedged one here stalls the sweep before a
    single package is looked at.

    A timeout is not caught: it propagates, as the `check=True` failure beside
    it already does. That exits non-zero, which is the safe direction for a
    gate — a sweep that cannot name its scanner must not run, because the
    version is what every cache key is keyed on.
    """
    out = subprocess.run(
        ["guarddog", "--version"], capture_output=True, text=True, check=True,
        timeout=timeout,
    )
    return out.stdout.strip().splitlines()[0]


def risks_problem(holder: dict) -> str | None:
    """Why the `risks` of a report or a cache entry cannot be judged, if so.

    Every element counts. Dropping the ones that are not objects would judge
    the package on the rest, and call it clean when there is no rest.
    """
    risks = holder.get(RISKS_KEY)
    if not isinstance(risks, list):
        return f"{RISKS_KEY!r} is missing or not a list"
    if not all(isinstance(risk, dict) for risk in risks):
        return f"{RISKS_KEY!r} holds something that is not an object"
    return None


def _scan_filled_in(report: dict) -> bool:
    """Whether it holds either of the keys a scan fills in: PyPI had the release."""
    return RESULTS_KEY in report or RISKS_KEY in report


def _report_problem(report: dict) -> str | None:
    """Why a report is refused, if it is: the field that cannot be read.

    A failed download is the one report allowed to lack `results` and `risks`:
    its `errors` say why, and a shape problem beside them would only obscure it.
    Without errors that say why, their absence is refused like any other.
    """
    if not isinstance(report.get(ERRORS_KEY), dict):
        return f"{ERRORS_KEY!r} is missing or not an object"
    if not report[ERRORS_KEY] and not isinstance(report.get(RESULTS_KEY), dict):
        return f"{RESULTS_KEY!r} is missing or not an object on a scan that reported no errors"
    if not _scan_filled_in(report):
        return None
    return risks_problem(report)


def entry_problem(entry: object) -> str | None:
    """Why a cache entry cannot be judged, or None for one that can.

    This wrapper never writes such an entry, so it takes a damaged or
    hand-edited cache. The sweep scans the package again.
    """
    if not isinstance(entry, dict):
        return "it is not an object"
    if not isinstance(entry.get(ERRORS_KEY), dict):
        return f"{ERRORS_KEY!r} is missing or not an object"
    return risks_problem(entry)


def _entry_errors(entry: object) -> dict:
    """The errors of an entry that may be damaged: none, if they cannot be read."""
    errors = entry.get(ERRORS_KEY) if isinstance(entry, dict) else None
    return dict(errors) if isinstance(errors, dict) else {}


def _refusal(detail: str) -> str:
    return (f"unrecognised report shape — {detail}; "
            f"refusing to read this as a completed scan")


def _pypi_release_key(version: str) -> str | None:
    """PyPI's own spelling of `version`, when it differs from the one given.

    `uv` reads a version out of the wheel *filename*; PyPI keys its release
    index on the PEP 440 canonical form. Those usually agree and
    occasionally do not. NVIDIA ships
    `cuda_toolkit-13.0.3.0-py2.py3-none-any.whl` under a release PyPI calls
    `13.0.3`, so a lock line saying `13.0.3.0` asks GuardDog for a version
    that, to the JSON API, does not exist — and an unscannable package is an
    INCOMPLETE that never passes. Four of that project's 39 releases are
    spelled this way, so it is a recurring shape and not one bad upload.

    Returns None when the canonical form is the string we already have,
    which is the overwhelmingly common case, and also when `version` is not
    a valid PEP 440 version at all — `canonicalize_version` hands those back
    unchanged, so they produce no second attempt.
    """
    canonical = canonicalize_version(version)
    return canonical if canonical != version else None


def _scan_once(name: str, version: str | None,
               timeout: float | None = SCAN_TIMEOUT_SECONDS) -> tuple[dict, dict | None]:
    """Run one `guarddog pypi scan` and reduce it to (entry, raw report).

    With no `version`, `name` is a directory and what is in it is scanned.

    The raw report is None when the output could not be read as one, which
    lets the caller tell "nothing worth storing" from "a report that has
    errors in it". Storing it is deliberately not done here: which version
    string a report is filed under is decided one level up.

    `timeout` of None waits forever, which is what this call used to do
    unconditionally; see `SCAN_TIMEOUT_SECONDS` for why that is a bug and
    not a default.
    """
    release = [] if version is None else ["--version", version]
    try:
        proc = subprocess.run(
            ["guarddog", "pypi", "scan", name, *release, "--output-format=json"],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        # `run` kills the child and reaps it before this is raised. GuardDog
        # clones in-process through pygit2 and spawns nothing of its own, so
        # no grandchild is left holding the captured pipes open.
        return {
            "issues": 0,
            "errors": {"guarddog-cached": f"no result after {timeout:g}s; scan killed"},
            "risks": [],
        }, None

    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        return {
            "issues": 0,
            "errors": {"guarddog-cached": f"exit {proc.returncode}, unparseable output: "
                                          f"{detail[-1] if detail else '(no output)'}"},
            "risks": [],
        }, None

    if not isinstance(report, dict):
        return {"issues": 0, "errors": {"guarddog-cached": "output was not an object"},
                "risks": []}, None

    # GuardDog's own errors are kept wherever they can be read. A report whose
    # `errors` cannot be is refused below, and only the wrapper's error is left.
    errors = report.get(ERRORS_KEY)
    errors = dict(errors) if isinstance(errors, dict) else {}

    # The verdict rests on `risks`, so a report whose `risks` cannot be judged
    # is unreadable rather than reassuring — the gate must not be able to pass
    # a package by failing to find the field it judges on.
    #
    # The refusal goes beside GuardDog's own errors, not in their place: they
    # say what else went wrong, and a waiver for one of them must not clear
    # this. Whichever field is refused, the risks that can be read are kept, so
    # that a waiver for the refusal does not clear a finding along with it.
    problem = _report_problem(report)
    if problem:
        errors.setdefault("guarddog-cached", _refusal(problem))
    risks = report.get(RISKS_KEY)
    if not isinstance(risks, list):
        risks = []

    if proc.returncode != 0:
        errors.setdefault("guarddog-cached", f"guarddog exited {proc.returncode}")

    scanned_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    return {
        "issues": report.get("issues", 0),
        "scanned_at": scanned_at,
        "errors": errors,
        # `path` is deliberately dropped: it names a temp directory that
        # stopped existing the moment GuardDog returned.
        #
        # `results` is read for the shape check above and then discarded. It
        # is the raw per-rule match list, roughly twice the size of `risks`,
        # and nothing reads it now that the verdict comes from `risks` — a
        # field that looks like it feeds the gate and does not is the hazard
        # this rework exists to remove. Re-scanning regenerates it; the cache
        # is a cache, not an archive.
        "risks": [
            {field: risk[field] for field in RISK_FIELDS if field in risk}
            for risk in risks if isinstance(risk, dict)
        ],
        "risk_score": _kept_score(report.get("risk_score")),
    }, report


def _same_failure(first: object, second: object, version: str, alternative: str) -> bool:
    """Whether the retry's message says nothing that the first one did not.

    GuardDog names the version it was asked for, so the two may differ in that
    alone. Its wording is not read: any other difference shows both.
    """
    return first == second or (
        isinstance(first, str) and first.replace(version, alternative) == second)


def _with_failed_retry(first: dict, retried: dict, version: str, alternative: str) -> dict:
    """The first attempt's entry, with what a retry that also failed adds to it.

    Its errors and its risks, even from a retry that could not get the release
    either: it may have failed in another way, been killed or been refused, and
    a waiver for the first attempt's error must not pass the package with that
    unseen. The risks are the retry's alone, since a first attempt that is
    retried has none.
    """
    errors = dict(first["errors"])
    for rule, message in retried["errors"].items():
        if rule not in errors:
            errors[rule] = f"retried as {alternative}: {message}"
        elif not _same_failure(errors[rule], message, version, alternative):
            errors[rule] = f"{errors[rule]}; retried as {alternative}: {message}"
    return {**first, "errors": errors, "risks": retried["risks"]}


def scan_package(name: str, version: str, guarddog_version: str | None = None,
                 timeout: float | None = SCAN_TIMEOUT_SECONDS) -> dict:
    """Scan one package and return the facts, never a judgement.

    A crash, a timeout or unparseable output all become an `errors` entry
    rather than an empty-and-therefore-clean result: the caller must not be
    able to mistake "the tool broke" for "the package is fine".

    Given `guarddog_version`, a completed scan also has its full report
    stored beside the cache — the trimming in `_scan_once` is lossy by
    design, and the part it drops is the part a human needs to review a
    finding. The argument is optional so that a caller exercising the
    trimming need not invent a version; the driver always passes one.
    """
    entry, report = _scan_once(name, version, timeout)

    # A failed scan can mean only that we asked for a version string PyPI
    # does not use as a release key, so a second attempt against the
    # canonical form is worth one round trip.
    #
    # Only a report with neither of the keys a scan fills in can mean that, and
    # such a report has always failed. With either key, PyPI had the release,
    # and a second answer must not clear what the first one showed. With no
    # report (a timeout, output that cannot be read) nothing was said about the
    # spelling: GuardDog reports an unknown version as an ordinary report.
    #
    # This cannot smuggle in a different release. PyPI refuses two releases
    # whose versions compare equal under PEP 440, so the canonical form
    # resolves either to this same release or to nothing at all: a genuine
    # `2.114.0` that could not be fetched retries as `2.114`, finds no such
    # release, and keeps the error it already had. The retry is accepted only
    # when it completes, so "not checked" still never becomes a pass.
    scanned_version = None
    if report is not None and not _scan_filled_in(report):
        alternative = _pypi_release_key(version)
        if alternative is not None:
            retried, retried_report = _scan_once(name, alternative, timeout)
            if not retried["errors"]:
                entry, report = retried, retried_report
                scanned_version = alternative
                print(f"  · PyPI has this release as {alternative}; scanned that",
                      flush=True)
            else:
                entry = _with_failed_retry(entry, retried, version, alternative)

    if scanned_version is not None:
        # The lock's spelling stays the identity — cache key, report filename
        # and waiver key all keep `version`, so a reviewer waives the string
        # they can actually see in `uv.lock`. This field is the only record
        # in the entry that the two differ.
        entry["scanned_version"] = scanned_version

    # Only a completed scan is kept, matching the rule for the cache. A report
    # an earlier scan left stays, so one can sit beside a package that is now
    # failing to scan: the sweep says so where it points at it.
    if guarddog_version is not None and not entry["errors"] and report is not None:
        save_report(name, version, guarddog_version, report, entry["scanned_at"],
                    scanned_version)

    return entry


def _not_read(rule: str, message: str) -> dict:
    """The entry of a git source that nothing was learnt about."""
    return {"issues": 0, "errors": {rule: message}, "risks": []}


def scan_git(source: sources.Source, guarddog_version: str | None = None,
             timeout: float | None = SCAN_TIMEOUT_SECONDS) -> dict:
    """Fetch one git source, scan its checkout, and return the facts.

    The same entry as `scan_package` returns, and like it never a judgement.
    `timeout` limits the fetch and the scan each. One deadline over both would
    let a slow fetch leave the scan no time. A git call is limited by
    `gitsource.GIT_TIMEOUT_SECONDS` even when `timeout` is None.

    A scan that did not finish is `gitsource.SCAN_INCOMPLETE`, which no waiver
    clears: nobody can say how much of the checkout it read. A single rule that
    failed in a scan that did finish keeps its own name, as for a package.
    """
    deadline = None if timeout is None else time.monotonic() + timeout
    try:
        with tempfile.TemporaryDirectory(prefix="guarddog-cached-git-") as work:
            # One folder down, as an sdist unpacks, so that rules written for
            # `*/setup.py` see the one at the top of the repository. Resolved,
            # as GuardDog resolves what it is given: the paths checked for
            # length are then the ones it walks.
            tree = Path(os.path.realpath(work)) / "tree"
            try:
                not_scanned = gitsource.checkout(
                    source.git, tree / f"{source.name}-{source.git.commit[:12]}", deadline)
            except gitsource.FetchError as exc:
                return _not_read(exc.rule, exc.message)
            except OSError as exc:  # no git here, or no room for what it writes
                return _not_read(gitsource.FETCH_FAILED,
                                 sources.printable(f"could not be fetched: {exc}"))
            entry, report = _scan_once(str(tree), None, timeout)
    except (OSError, RecursionError) as exc:
        # Making or removing the checkout, or starting GuardDog. It must not
        # end the sweep, and what it left of this source cannot be relied on.
        return _not_read(gitsource.SCAN_INCOMPLETE,
                         sources.printable(f"the scan did not finish: {exc}. Run it again"))

    unfinished = entry["errors"].pop("guarddog-cached", None)
    # What GuardDog prints for a scan that failed has errors and no results.
    if not unfinished and report is not None and not isinstance(report.get(RESULTS_KEY), dict):
        unfinished = "GuardDog reported no results"
    if unfinished:
        entry["errors"][gitsource.SCAN_INCOMPLETE] = f"{unfinished}. Run it again"

    if guarddog_version is not None and not entry["errors"] and report is not None:
        save_report(source.key, None, guarddog_version, {**report, "package": source.name},
                    entry["scanned_at"], package=source.name)
    entry["errors"].update(not_scanned)
    return entry


def _kept_score(score: object) -> dict:
    """GuardDog's own headline score, for the report only — never the verdict.

    tqdm scores 7.2/10 `high_risk` for an api.telegram.org URL in
    `contrib/telegram.py`, and pyyaml 8.8. Gating on the label would block
    two of six ordinary packages, so it is shown to the human and ignored by
    the machine.
    """
    if not isinstance(score, dict):
        return {}
    return {key: score[key] for key in ("score", "label", "findings_count") if key in score}


def severity_blocks(severity: object) -> bool:
    """Whether a risk of this severity fails the gate. Unknown severities do.

    Defaulting this way round is the whole lesson of the previous gate. That
    one asked "is this rule name in my blocking list?", so a vocabulary it no
    longer recognised answered "no" to everything and blocked nothing. Here a
    severity this wrapper has never heard of is treated as blocking: if
    GuardDog's vocabulary moves under us the gate becomes noisy, which is
    survivable, rather than silent, which is not.
    """
    if severity not in RISK_SEVERITIES:
        return True
    return RISK_SEVERITIES.index(severity) >= RISK_SEVERITIES.index(BLOCKING_SEVERITY)


def risk_label(risk: dict) -> str:
    """How a risk is named in reports and in `accepted.json`.

    The threat rule is preferred over the risk name because it is the
    narrower of the two: `threat-network-exfiltration` waives one detection,
    where `risk.network.outbound` would waive every rule that rolls up into
    it.
    """
    return str(risk.get("threat_rule") or risk.get("name") or "unnamed-risk")


def verdict_for(entry: dict, waived: set[str]) -> tuple[str, list[str]]:
    """Decide an entry's verdict. Pure, and recomputed on every read.

    Returns the verdict and the identifiers that caused it, so the caller
    can say *why* rather than only *what*.

    No waiver clears a rule in `NOT_WAIVABLE`. Where a waiver does clear one
    in `NOT_SCANNED`, what is left with no findings is ACCEPTED, not CLEAN.

    An entry that cannot be judged is INCOMPLETE whatever is waived: a waiver
    accepts a finding, and nobody can say what this entry found.
    """
    if entry_problem(entry):
        return INCOMPLETE, sorted(set(_entry_errors(entry)) - waived | {"guarddog-cached"})

    unrun = sorted(set(entry["errors"]) - (waived - NOT_WAIVABLE))
    if unrun:
        return INCOMPLETE, unrun

    risks = entry["risks"]
    # A waiver names either the threat rule or the rolled-up risk, so that a
    # reviewer can accept one detection or a whole category deliberately.
    live = [
        risk for risk in risks
        if not ({risk_label(risk), str(risk.get("name") or "")} & waived)
    ]

    blocking = sorted({
        risk_label(risk) for risk in live if severity_blocks(risk.get("severity"))
    })
    if blocking:
        return BLOCKED, blocking
    if live:
        return ADVISORY, sorted({risk_label(risk) for risk in live})
    unread = sorted(set(entry["errors"]) & NOT_SCANNED)
    if unread:
        return ACCEPTED, unread
    return CLEAN, []


def _encodable(text: str) -> str:
    """`text`, with a character that cannot be written out, as its escape.

    JSON can hold half a surrogate pair, and printing one raises.
    """
    return text.encode(errors="backslashreplace").decode()


def _as_it_is(value: object) -> str:
    """A value of a shape GuardDog does not give, as it is. Empty: nothing."""
    return "" if value in (None, [], {}, "") else repr(value)


def _score_text(score: object) -> str:
    """What to show of an entry's `risk_score`, which may be damaged. Empty: nothing.

    A value that is not an object with a label is shown as it is. It decides
    nothing.
    """
    if not isinstance(score, dict) or not score.get("label"):
        return _as_it_is(score)
    if score["label"] == "no_risks_detected":
        return ""
    return _encodable(f"{score.get('score')}/10 ({score['label']})")


def _tactics_text(tactics: object) -> str:
    """The same for a risk's `mitre_tactics`, a list of names from GuardDog."""
    if isinstance(tactics, list) and all(isinstance(tactic, str) for tactic in tactics):
        return _encodable(", ".join(tactics))
    # Not joined: a string would come apart into its characters.
    return _as_it_is(tactics)


def render(label: str, entry: dict, verdict: str, rules: list[str]) -> str:
    """Human-readable detail for one package, from the stored facts."""
    lines = []
    problem = entry_problem(entry)
    if verdict == INCOMPLETE:
        errors = _entry_errors(entry)
        if problem:
            errors["guarddog-cached"] = f"unusable cache entry — {problem}"
        lines.append(f"  ⚠ INCOMPLETE — {label} was not fully checked:")
        for rule in rules:
            lines.append(f"      {rule}: {errors.get(rule, 'no message recorded')}")
    elif verdict == BLOCKED:
        lines.append(f"  ✗ BLOCKED — {label} matched {', '.join(rules)}")

    if problem:
        return "\n".join(lines)  # nothing below can be read from it

    score = _score_text(entry.get("risk_score"))
    if score:
        # Shown, not acted on — see `_kept_score`.
        lines.append(f"  · GuardDog score {score}")

    for risk in sorted(entry["risks"],
                       key=lambda r: (risk_label(r), str(r.get("threat_location") or ""))):
        name = risk_label(risk)
        marker = "✗" if verdict == BLOCKED and name in rules else "·"
        severity = risk.get("severity", "?")
        tactics = _tactics_text(risk.get("mitre_tactics"))
        lines.append(f"  {marker} {name} [{severity}]"
                     f"{f' · {tactics}' if tactics else ''}")
        detail = f"      {risk.get('threat_location') or risk.get('file_path') or ''} " \
                 f"{risk.get('threat_description') or ''}"
        if detail.strip():
            lines.append(detail.rstrip())
    return "\n".join(lines)


# --- driver --------------------------------------------------------------

#: What `told` holds for the sweep run inside it.
_TOLD: ContextVar[list[sources.Source] | None] = ContextVar("told", default=None)
#: Whether the working directory's old cache file is left where it is.
_KEEP_LEGACY_CACHE: ContextVar[bool] = ContextVar("keep_legacy_cache", default=False)

#: Said when nothing told this run which index and files the pins come from.
NOT_CHECKED = ("Without --lock, which index and files each pin comes from was not "
               "checked: each is judged as PyPI's release.")


@contextmanager
def told(found: list[sources.Source], *, keep_legacy_cache: bool = False) -> Iterator[None]:
    """Have `main`, run inside, judge these entries rather than read its file.

    For a caller that has read the file and its lock already, and may have cut
    the entries down, which no requirements file can say. `keep_legacy_cache` is
    for a caller that may change nothing in the working directory.
    """
    token = _TOLD.set(found)
    kept = _KEEP_LEGACY_CACHE.set(keep_legacy_cache)
    try:
        yield
    finally:
        _KEEP_LEGACY_CACHE.reset(kept)
        _TOLD.reset(token)

def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog=Path(argv[0]).name,
        description="Scan everything a requirements file names, reusing a "
                    "machine-wide cache of previous scans.",
    )
    parser.add_argument("requirements", help="a requirements file, as `uv export` writes one")
    parser.add_argument(
        "--lock", type=Path, default=None, metavar="UV_LOCK",
        help="the uv.lock the requirements were exported from. It says which local "
             "lines are the repository's own, the hashes that identify archives, and "
             "which index and files each pin comes from. Without it, every local line "
             "is reported as not checked, and every pin is judged as PyPI's release.",
    )
    parser.add_argument(
        "--time-budget", type=float, default=None, metavar="SECONDS",
        help="stop starting new scans once SECONDS have elapsed, and exit "
             f"{EXIT_UNFINISHED}. Cached packages are still evaluated, and every "
             "completed scan is saved, so re-running continues where this left off. "
             "The budget bounds when a scan starts, not when it ends.",
    )
    parser.add_argument(
        "--scan-timeout", type=float, default=SCAN_TIMEOUT_SECONDS, metavar="SECONDS",
        help=f"kill any single scan still running after SECONDS (default "
             f"{SCAN_TIMEOUT_SECONDS:g}). A killed scan is INCOMPLETE rather than a "
             f"pass, and is not cached, so the next run tries it again. 0 waits "
             f"forever, which risks a sweep that never returns. For a git source "
             f"the fetch and the scan each get SECONDS, and no one git call gets "
             f"more than {gitsource.GIT_TIMEOUT_SECONDS:g} whatever is given.",
    )
    return parser.parse_args(argv[1:])


def _exit_on(signum, frame):
    raise SystemExit(128 + signum)


@contextmanager
def _cleanup_on_termination() -> Iterator[None]:
    """Turn a signal that would kill outright into an exit, so `finally` runs.

    A git checkout is removed however the run ends. A signal somebody else has
    taken over, or set to be ignored, as `nohup` does, is left alone.
    """
    taken = [signum for signum in (signal.SIGTERM, signal.SIGHUP)
             if signal.getsignal(signum) == signal.SIG_DFL]
    for signum in taken:
        signal.signal(signum, _exit_on)
    try:
        yield
    finally:
        for signum in taken:
            signal.signal(signum, signal.SIG_DFL)


def main(argv: list[str]) -> int:
    with _cleanup_on_termination():
        return _sweep(argv)


def _sweep(argv: list[str]) -> int:
    args = _parse_args(argv)
    budget = args.time_budget
    # 0 is the explicit "wait forever" escape hatch, for the slow link where a
    # real scan would outlast any defensible default.
    scan_timeout = args.scan_timeout or None

    req_path = Path(args.requirements)
    print(f"Requirements file: {req_path}")
    if not req_path.exists():
        print(f"requirements file not found: {req_path}", file=sys.stderr)
        return 2

    guarddog_version = get_guarddog_version()
    cache = load_cache()
    accepted = load_accepted()
    if accepted["ignored"]:
        print(f"⚠ Waivers are not applied: {accepted_path()} is ignored: "
              f"{accepted['ignored']}.", flush=True)
    entries = cache["entries"]

    if not _KEEP_LEGACY_CACHE.get() and discard_legacy_cache():
        print(f"Removed stale ./{LEGACY_CACHE_NAME} (predates structured results; "
              f"its packages will be re-scanned)", flush=True)

    found = _TOLD.get()
    if found is None:
        found = parse_requirements(req_path, args.lock)
        if args.lock is None and any(source.kind == sources.REGISTRY for source in found):
            print(NOT_CHECKED, flush=True)
    print(f"GuardDog v{guarddog_version} — {len(found)} packages to evaluate", flush=True)

    tally = {CLEAN: 0, ADVISORY: 0, BLOCKED: 0, INCOMPLETE: 0, ACCEPTED: 0}
    problems: list[tuple[str, str, list[str], Path, object]] = []
    skipped: list[str] = []
    cached = scanned = 0
    started = time.monotonic()

    try:
        for source in found:
            name, version = ((source.name, source.version) if source.kind == sources.REGISTRY
                             else (source.key, None))
            label = waiver_key(name, version)
            key = entry_key(name, version, guarddog_version)
            waived = waived_rules(accepted, name, version)

            entry = entries.get(key)
            if source.problem:
                # Nothing to fetch or scan, so nothing to reuse either.
                entry = {"issues": 0, "errors": dict([source.problem]), "risks": []}
            elif entry_problem(entry):
                entry = None  # absent or damaged: either way there is no result to reuse
            if entry is None and budget is not None and time.monotonic() - started >= budget:
                # Keep going rather than break: cached packages cost nothing
                # and the report is more use when it says what *is* known.
                skipped.append(label)
                print(f"[skipped] {label} — time budget reached", flush=True)
                continue

            if source.problem:
                print(f"[not scanned] {label}", flush=True)
            elif entry is not None:
                cached += 1
                print(f"[cached] {label}", flush=True)
            else:
                scanned += 1
                print(f"[scanning] {label}", flush=True)
                if source.git:
                    entry = scan_git(source, guarddog_version, scan_timeout)
                else:
                    entry = scan_package(name, version, guarddog_version, scan_timeout)
                # Only complete scans are cached. An incomplete one is a
                # non-result; freezing it would be the very bug this
                # wrapper exists to avoid. Content a commit does not hold is
                # the exception: that stays true of the commit.
                if not set(entry["errors"]) - set(gitsource.CONTENT_NOT_SCANNED):
                    entries[key] = entry
                    save_cache(cache)

            verdict, rules = verdict_for(entry, waived)
            tally[verdict] += 1
            detail = render(label, entry, verdict, rules)
            if detail:
                print(detail, flush=True)
            for rule in sorted(set(_entry_errors(entry)) & NOT_SCANNED & waived):
                print(f"  ⚠ ACCEPTED without being scanned — {label}: "
                      f"{rule}: {entry['errors'][rule]}", flush=True)
            if source.path_only:
                print("  · a waiver for this covers the path, not what is in it: the same "
                      "path in every repository on this machine", flush=True)
            if source.kind == sources.GIT:
                print(METADATA_NOTE, flush=True)
            if verdict in (BLOCKED, INCOMPLETE):
                problems.append((label, verdict, rules,
                                 report_path(name, version, guarddog_version),
                                 entry.get("scanned_at")))
    except KeyboardInterrupt:
        save_cache(cache)
        print(f"\n⚠ Interrupted. {cached} cached, {scanned} scanned this run; "
              f"completed scans are saved and will be reused.", flush=True)
        return 130

    save_cache(cache)

    print(f"\nSummary: {cached} cached, {scanned} scanned"
          f"{f', {len(skipped)} skipped' if skipped else ''}.")
    print(f"  clean {tally[CLEAN]} · advisory findings {tally[ADVISORY]} · "
          f"BLOCKED {tally[BLOCKED]} · INCOMPLETE {tally[INCOMPLETE]}"
          f"{f' · accepted unscanned {tally[ACCEPTED]}' if tally[ACCEPTED] else ''}")

    if problems:
        print("\nNot passed:")
        for label, verdict, rules, report, scanned_at in problems:
            print(f"  {verdict.upper():10s} {label}  ({', '.join(rules)})")
            if set(rules) & NOT_WAIVABLE:
                print(f"  {'':10s} cannot be waived")
            # There may be none: entries cached before reports existed have
            # none, and a failed scan stores none. Say nothing rather than name
            # a path that is not there. One that is there may be another scan's,
            # whatever the verdict. Not `report.exists()`, which raises where
            # `reports/` cannot be searched.
            if os.path.exists(report):
                print(f"  {'':10s} {_matched_code(report, scanned_at)}")
        print()
        # An ignored file waives nothing, whatever is added to it.
        if not accepted["ignored"]:
            print(f"Accept a reviewed finding by adding it to {accepted_path()}")
        print("Read the matched code before accepting one: the cache stores "
              "where a rule fired, not what it fired on.")
        # A definite failure outranks an unfinished run: something here is
        # known to be wrong, and more scanning will not change that.
        return 1

    if skipped:
        print(f"\n⏱ Time budget reached with {len(skipped)} package(s) never scanned:")
        for label in skipped[:10]:
            print(f"  {label}")
        if len(skipped) > 10:
            print(f"  … and {len(skipped) - 10} more")
        print("\nCompleted scans are cached; re-run to continue where this stopped.")
        return EXIT_UNFINISHED

    return 0


def cli() -> None:
    sys.exit(main(sys.argv))


if __name__ == "__main__":
    cli()
