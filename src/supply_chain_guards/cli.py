"""`supply-chain-guards`: the gate's five commands, run in a repository's root.

These were Makefile recipes, copied by hand into every repository that had
the gate. Each repository's Makefile now keeps thin targets that call this
command, so a fix lands once.

    audit         OSV/GHSA known-advisory scan of the committed uv.lock
    scan          GuardDog static analysis of every package in uv.lock (cached),
                  or with --changed-since REF of those new since REF
    verify        audit, then scan
    upgrade-safe  resolve an upgrade in a private copy, run both scans on it
                  there, and replace uv.lock only if both pass
    upgrade       upgrade with only a 7-day quarantine, bypassing both scans

`audit`, `verify` and `upgrade-safe` pass an advisory that a person has
accepted in supply-chain/accepted-advisories.toml, one advisory for one package
at one version, with a reason and an end date, and name it on every run (see the
README, and `advisories`). With that file there, osv-scanner reports as JSON and
the list is printed here; a run of it that did not finish never passes. With no
file, osv-scanner prints for itself. `audit --changed-since REF` marks each
entry in use as added, changed or unchanged since REF.

Exit codes: 0 passed; 1 the gate failed or a step it needs failed; 2 the
command cannot run here; 75 the time budget ran out before every package
was scanned, which is not a pass; 130 interrupted; 143 terminated. The exit
codes of osv-scanner and uv are not passed on.

Four things the recipes did are done differently here, all on purpose:

* The flattened requirements go to a private temporary directory, unique to
  each run, rather than to a fixed `tmp/flat-requirements.txt`. The recipes
  moved that file out of /tmp so that another repository's export could not
  replace it between this repository's export and its read; a fixed path in
  the repository still let two sweeps in the same repository do the same.
* `upgrade-safe` does not let uv lock in the repository: the recipe's
  `uv lock` overwrote it, so the unscanned candidate was the repository's lock
  for as long as the scans ran. The candidate is resolved and scanned in a
  private copy (see `private_copy`), renamed over uv.lock only when both scans
  have passed, and installed with `uv sync --locked`, which will not rewrite
  it. It refuses to start while `uv.lock.preupgrade` exists: an older version
  left that file when an upgrade did not finish, and it is the one copy of the
  lock from before.
* `upgrade-safe` resolves the candidate with builds turned off, so a
  dependency that needs one is refused. The recipe's `uv lock` built it, which
  ran its code before either scan had read it. uv still builds some local
  directories, by version: see the README.
* osv-scanner is given an empty configuration. The recipes let it read an
  osv-scanner.toml beside the lock, so a repository could accept its own
  advisories without a word, with no reason and no end date.

GuardDog runs in this process, not through `uv run guarddog-cached`. The
recipes needed `uv run --frozen --no-sync` so that uv would not install a
rejected candidate's packages before scanning them; with no `uv run` there
is no sync to prevent.
"""
from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import tomllib
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from supply_chain_guards import advisories, guarddog_cached, private_copy, sources

LOCK = Path("uv.lock")
BACKUP = Path("uv.lock.preupgrade")
#: The configuration osv-scanner would take from beside the lock. It is not read.
REPOSITORY_OSV_CONFIG = LOCK.with_name("osv-scanner.toml")

#: How old a release must be before `upgrade` will take it.
QUARANTINE = timedelta(days=7)

INSTALL_HINTS = {
    "osv-scanner": "Install via 'brew install osv-scanner', "
                   "'go install github.com/google/osv-scanner/cmd/osv-scanner@latest', "
                   "or https://github.com/google/osv-scanner/releases",
    "guarddog": "Install via 'uv tool install guarddog', 'pip install guarddog', "
                "or 'docker pull ghcr.io/datadog/guarddog'",
}


class Stop(Exception):
    """End the command with this exit code; the message is already printed."""

    def __init__(self, code: int):
        super().__init__(code)
        self.code = code


def say(*lines: str) -> None:
    print("\n".join(lines), flush=True)


def need(*tools: str) -> None:
    for tool in tools:
        if shutil.which(tool) is None:
            say(f"{tool} not installed. {INSTALL_HINTS[tool]}")
            raise Stop(1)


def need_lock() -> None:
    if not LOCK.is_file():
        say(f"No uv.lock in {Path.cwd()}. Run this in the root of a repository "
            f"that locks its dependencies with uv.")
        raise Stop(2)


def run(*argv: str, quiet: bool = False, env: dict[str, str] | None = None) -> int:
    out = subprocess.DEVNULL if quiet else None
    return subprocess.run(argv, stdout=out, env=env).returncode


def today() -> date:
    """The date an entry of accepted advisories is judged on: in UTC, everywhere."""
    return datetime.now(timezone.utc).date()


def accepted_advisories(repository: Path = Path()) -> list[advisories.Entry] | None:
    """The entries a person has committed, or None when there is no file."""
    try:
        return advisories.load(today(), repository)
    except advisories.Malformed as exc:
        say(advisories.shown(f"✗ {advisories.FILE} is malformed, so it accepts nothing and "
                             f"nothing was scanned: {exc}"))
        raise Stop(1)


def accepted_at(ref: str) -> list[advisories.Entry] | None:
    """The entries of the file as committed at `ref`, which is a commit.

    None at all when `ref` has no file, so that every entry is new since then.
    None, and said, when what it has there is malformed.
    """
    # ls-tree lists nothing, and exits 0, for a path that `ref` does not have.
    listed = subprocess.run(["git", "ls-tree", ref, "--", str(advisories.FILE)],
                            capture_output=True)
    if listed.returncode == 0 and not listed.stdout:
        return []
    held = subprocess.run(["git", "cat-file", "blob", f"{ref}:./{advisories.FILE}"],
                          capture_output=True)
    try:
        if held.returncode != 0:
            raise advisories.Malformed("it cannot be read")
        return advisories.parse(held.stdout, today())
    except advisories.Malformed as exc:
        say(advisories.shown(f"⚠ {advisories.FILE} at {ref} is malformed, so the entries "
                             f"cannot be compared with it: {exc}"))
        return None


def osv_passes(base_ref: str | None = None, repository: Path = Path(),
               lock: Path = LOCK) -> bool:
    """Whether osv-scanner passed the lock. Its own code is not passed on.

    `lock` is uv.lock in the working directory, or a candidate in a private copy.
    The accepted advisories and a configuration of osv-scanner's are looked for
    in `repository`.

    0 is no findings and 1 is findings. After anything else there is no
    verdict to read, and the output says so without guessing at a cause.

    `--config` is load-bearing: without it, osv-scanner reads an
    osv-scanner.toml that stands beside the lock, so a repository could hide
    its own advisories, with no reason and no end date. Whatever of that name is
    there, a file, a link or a directory, is said not to be read. It is never
    opened, and a link is not followed: `Path.is_file()` follows one, and can
    raise, which would end the command before the scan.
    """
    if base_ref is not None:
        need_commit(base_ref)
    entries = accepted_advisories(repository)
    if os.path.lexists(repository / REPOSITORY_OSV_CONFIG):
        say(f"⚠ {REPOSITORY_OSV_CONFIG} is there and is not read.")
    # osv-scanner reads A:B as a parser and a path. With nothing before the
    # first colon it takes the rest for the path, and chooses the parser itself.
    given = f":{lock}" if ":" in str(lock) else str(lock)
    command = ("osv-scanner", f"--lockfile={given}", "--config=/dev/null")
    if entries is None:
        code = run(*command)
    else:
        done = subprocess.run((*command, "--format=json"), stdout=subprocess.PIPE)
        code = done.returncode
    if code not in (0, 1):
        ending = f"was ended by signal {-code}" if code < 0 else f"exited {code}"
        say(f"✗ osv-scanner {ending}: the scan did not finish cleanly.")
    if entries is not None and code in (0, 1):
        return entries_pass(entries, done.stdout if code else None, base_ref)
    return code == 0


def entries_pass(entries: list[advisories.Entry], report: bytes | None,
                 base_ref: str | None) -> bool:
    """Whether an entry covers every finding; each entry and finding is named.

    `report` is from the run that found something, None from one that did not:
    the verdict and what is printed come from that one run.
    """
    findings = []
    if report is None:
        say("✓ osv-scanner found no advisory.")
    else:
        try:
            findings = advisories.read_report(report)
        except advisories.Unreadable as exc:
            say(advisories.shown("✗ osv-scanner found something, and its report cannot be "
                                 f"read ({exc}), so nothing is accepted."))
            return False
    marked = {}
    if base_ref is not None:
        base = accepted_at(base_ref)
        if base is not None:
            marked = advisories.marks(entries, base, base_ref)
    passes, lines = advisories.judge(entries, findings, today(), marked)
    if lines:
        say(*lines)
    return passes


def need_commit(ref: str) -> None:
    """Stop unless `ref` is a commit here: nothing can be compared with it."""
    if run("git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", quiet=True) != 0:
        say(f"✗ {ref} is not a commit here, so what changed since it is unknown.")
        raise Stop(2)


def locked_at(ref: str) -> sources.Baseline | None:
    """Every identity uv.lock pins as committed at `ref`.

    None when `ref` has no uv.lock, so that a repository's first lock is
    scanned whole. A ref that does not exist, or a lock that cannot be read,
    stops the command: guessing would mean scanning nothing, or everything
    without saying why.
    """
    need_commit(ref)
    if run("git", "cat-file", "-e", f"{ref}:./{LOCK}", quiet=True) != 0:
        return None
    try:
        text = subprocess.run(["git", "show", f"{ref}:./{LOCK}"], capture_output=True,
                              text=True, check=True).stdout
        return sources.baseline(tomllib.loads(text))
    except (ValueError, RecursionError, AttributeError, TypeError, KeyError) as exc:
        say(f"✗ {LOCK} at {ref} cannot be read ({exc}).")
        raise Stop(2)


def all_exported(requirements: Path, lock: Path = LOCK) -> bool:
    """Whether every registry package in uv.lock is in the export of it.

    One the export leaves out is never scanned, so each is named and the gate
    fails. No flag or waiver passes it. Other sources are not compared.
    """
    found = guarddog_cached.parse_requirements(requirements)
    try:
        missing = sources.not_exported(lock, found)
    except (OSError, ValueError, RecursionError) as exc:
        say(f"✗ {LOCK} cannot be read ({exc}), so what uv export left out is unknown.")
        return False
    if not missing:
        return True
    say("✗ uv export left out packages that uv.lock pins, so nothing was scanned:",
        *(f"    {pin}" for pin in missing),
        "  Known causes:",
        "  - UV_NO_DEV or UV_NO_GROUP is set, which leaves groups out even with",
        "    --all-groups. Unset it and run again.",
        "  - Nothing in uv.lock depends on the package, after a bad merge or a hand",
        "    edit. Delete the [[package]] entry with that name and version from",
        "    uv.lock. Plain uv lock keeps it, and uv lock --upgrade-package can",
        "    upgrade a version of that name you use.")
    return False


def keep_changed(found: list[sources.Source], ref: str) -> list[sources.Source]:
    """The entries of `found` that uv.lock did not already pin at `ref`.

    A PyPI release is compared by name and version, names canonically, so
    `Foo_Bar` in one place and `foo-bar` in the other are one package, and by
    its files. Anything else is compared by its identity, and what has none,
    as an unrecognised line has none, is kept.
    """
    before = locked_at(ref)
    if before is None:
        say(f"No {LOCK} at {ref}: scanning all {len(found)} packages.")
        return found
    changed = [source for source in found if not before.pins(source)]
    say(f"{len(changed)} of {len(found)} packages are new or changed since {ref}.")
    return changed


def guarddog_sweep(budget: float | None, scan_timeout: float | None,
                   changed_since: str | None = None,
                   copy: private_copy.Copy | None = None) -> int:
    """Flatten uv.lock and scan every package it locks, through the cache.

    Every dependency group, extra and workspace member is exported, and the
    scan starts only if no registry package in uv.lock is missing from that.

    `uv export --frozen` is load-bearing: without it, an export from a lock
    that has drifted from pyproject.toml re-resolves and rewrites uv.lock, so
    a read-only command would edit the lock and then scan a resolution nobody
    chose, and `verify` would audit one lock and scan another.

    With `changed_since`, only what uv.lock did not already pin at that ref, as
    something the gate accepts, is scanned, and whatever cannot be told apart from it: what a pull request
    adds. That is what makes the
    scan affordable in CI, which starts with no cache.

    With `copy`, the lock is the candidate there, and nothing in the working
    directory is changed.
    """
    with tempfile.TemporaryDirectory(prefix="supply-chain-guards-") as workdir:
        requirements = Path(workdir) / "requirements.txt"
        export = ("export", "--frozen", "--no-hashes", "--all-groups", "--all-extras",
                  "--all-packages", "-o", str(requirements))
        command, env = (["uv", *export], None) if copy is None else (copy.uv(*export), copy.env)
        lock = LOCK if copy is None else copy.lock
        if run(*command, quiet=True, env=env) != 0:
            say("✗ uv export failed, so there is nothing to scan.")
            return 1
        if not all_exported(requirements, lock):
            return 1
        # Read here, with the lock: it says whose release each pin is.
        found = guarddog_cached.parse_requirements(requirements, lock)
        if changed_since is not None:
            found = keep_changed(found, changed_since)
            if not found:
                say("Nothing to scan.")
                return 0
        argv = ["guarddog-cached", str(requirements)]
        if budget is not None:
            argv += ["--time-budget", f"{budget:g}"]
        if scan_timeout is not None:
            argv += ["--scan-timeout", f"{scan_timeout:g}"]
        with guarddog_cached.told(found, keep_legacy_cache=copy is not None):
            return guarddog_cached.main(argv)


def unfinished_note() -> None:
    say("",
        "⏱ Time budget reached before every package was scanned. UNFINISHED is not",
        "  a pass. Completed scans are cached: run it again to continue. (make turns",
        "  this 75 into its own exit 2; a caller that must tell 'unfinished' from",
        "  'blocked' should run supply-chain-guards directly.)")


# --- the commands -------------------------------------------------------------

def audit(args: argparse.Namespace) -> int:
    need("osv-scanner")
    need_lock()
    return 0 if osv_passes(args.changed_since) else 1


def scan(args: argparse.Namespace) -> int:
    need("guarddog")
    need_lock()
    status = guarddog_sweep(args.time_budget, args.scan_timeout,
                            getattr(args, "changed_since", None))
    if status == guarddog_cached.EXIT_UNFINISHED:
        unfinished_note()
    return status


def verify(args: argparse.Namespace) -> int:
    need("osv-scanner", "guarddog")
    need_lock()
    if not osv_passes():
        return 1
    return scan(args)


def upgrade_safe(args: argparse.Namespace) -> int:
    need("osv-scanner", "guarddog")
    # Before need_lock, which follows a link, and raises for a name too long.
    if os.path.islink(LOCK):
        say(f"✗ {LOCK} is a link. upgrade-safe replaces {LOCK} by renaming a file over it,",
            "  which would put a file where the link is. Make it a file, and run again.")
        return 2
    need_lock()
    if os.path.lexists(BACKUP):
        return leftover_backup()

    # Before anything is resolved: a malformed file stops the command here.
    accepted_advisories()
    repository = Path.cwd()
    for name in private_copy.leftovers(repository):
        say(f"⚠ {sources.printable(name)} is left over from a run that was stopped while it "
            f"replaced {LOCK}.",
            "  It is not read, and can be deleted.")
    try:
        status = _upgrade_candidate(args, repository)
        if status != 0:
            say("", f"{LOCK} was not changed.")
            return status
        return _sync_adopted()
    except KeyboardInterrupt:
        say("", "⚠ Interrupted — nothing adopted.")
        return 130


def leftover_backup() -> int:
    """Stop at what an earlier version of upgrade-safe left, and never touch it."""
    if BACKUP.is_symlink():
        say(f"✗ {BACKUP} exists and is a link. upgrade-safe does not follow or remove it:",
            "  see what it is, delete it, and run again.")
    else:
        say(f"✗ {BACKUP} exists: an earlier upgrade-safe did not finish, and that file",
            f"  is the lock from before it. Compare it with {LOCK}, then restore it",
            f"  (mv {BACKUP} {LOCK}) or delete it, and run again.")
    return 2


def _upgrade_candidate(args: argparse.Namespace, repository: Path) -> int:
    """Resolve and scan a candidate in a private copy, and adopt it if it passes.

    uv.lock is written in one place, after both scans have passed and the
    repository has been compared with what was copied: in full, and once more,
    reading files only, between the writing of the new lock and its rename.
    """
    try:
        copied = private_copy.survey(repository)
    except private_copy.Refused as refused:
        say("✗ upgrade-safe cannot be sure that a private copy of this repository resolves",
            "  as the repository itself would, so it resolved nothing:",
            f"  {sources.scrub(str(refused))}")
        return 2
    try:
        with private_copy.private_copy(copied) as copy:
            status, candidate = _resolve_and_scan(args, repository, copy, copied.members)
    except private_copy.Unsound as problem:
        say("", f"✗ {sources.scrub(str(problem))}")
        return 1
    if status != 0:
        return status

    changed = private_copy.changes(copied)
    if not changed:
        try:
            changed = private_copy.adopt(repository / LOCK, candidate,
                                         lambda: private_copy.last_look(copied))
        except OSError as exc:
            say("", f"✗ {LOCK} could not be replaced ({exc.strerror or exc}).")
            return 1
    if changed:
        say("", "✗ The repository changed while the scans ran, so nothing is adopted:",
            *(f"    {sources.scrub(name)}" for name in changed),
            "  Completed scans are cached, so another run is short.")
        return 1
    return 0


def _resolve_and_scan(args: argparse.Namespace, repository: Path, copy: private_copy.Copy,
                      members: frozenset[str] | None) -> tuple[int, bytes]:
    """Work on the private copy: (exit code, the candidate that was scanned)."""
    say("→ Resolving candidate upgrade...")
    # --no-build: uv builds a package that has no wheel and no static metadata,
    # which runs the package's code before either scan has read it. Some local
    # directories are built whatever the flags, depending on uv's version: code
    # that neither scan reads anyway (the README has the table).
    # --binary: it is not in uv's help, and without it `no-binary-package` in
    # [tool.uv] or UV_NO_BINARY_PACKAGE turns that package's build back on,
    # --no-build notwithstanding, with no warning.
    if run(*copy.uv("lock", "--upgrade", "--no-build", "--binary"), env=copy.env) != 0:
        # Much besides a refused build fails this, and uv's messages are not
        # parsed to tell which, so the note only says what one of them means.
        say("", "✗ uv did not resolve an upgrade. If it says that a package has no usable",
            "  wheels, or that building is disabled, that is on purpose:",
            "  a build runs the package's code before either scan has read it.")
        return 1, b""
    candidate = private_copy.candidate(copy, members)

    say("→ Tier 1 — OSV/GHSA known-advisory scan...")
    if not osv_passes(None, repository, copy.lock):
        say("", "✗ Candidate fails OSV/GHSA scan.",
            "  Skip an affected package: uv lock --upgrade-package <other> ...",
            "  Or pin a safe version in pyproject.toml and run upgrade-safe again.",
            f"  A person can also accept an advisory, in {advisories.FILE}: see the README.")
        return 1, b""

    say("→ Tier 2 — GuardDog static analysis on candidate deps (cached)...")
    status = guarddog_sweep(args.time_budget, args.scan_timeout, copy=copy)
    if status == 130:
        say("", "⚠ Interrupted — nothing adopted.")
        return 130, b""
    if status == guarddog_cached.EXIT_UNFINISHED:
        say("", "⏱ Time budget reached before the candidate was fully scanned.",
            "  Completed scans are cached — run it again to continue; the upgrade is",
            "  adopted only once a run gets all the way through.")
        return status, b""
    if status != 0:
        say("", "✗ Candidate fails GuardDog static analysis.")
        return 1, b""
    if copy.lock.read_bytes() != candidate:
        raise private_copy.Unsound(f"The candidate {LOCK} changed while it was scanned.")
    return 0, candidate


def _sync_adopted() -> int:
    """Install the adopted lock, in the repository.

    `--locked`: a plain `uv sync` rewrites a lock that does not fit the project,
    with a resolution no scan has read, and exits 0.
    """
    if run("uv", "sync", "--all-groups", "--locked") != 0:
        say("", f"✗ {LOCK} is updated, and both scans passed it, but uv sync failed: the",
            "  environment may not be in step with it. uv's own error is above. The adopted",
            "  lock may not fit this repository. If uv advises uv lock there, know that it",
            "  would write versions that no scan has read.",
            "  Fix the error above and run uv sync --all-groups --locked, or, if the lock",
            "  does not fit, run upgrade-safe again.")
        return 1
    say(f"✓ Clean across both tiers. {LOCK} updated and environment synced.")
    return 0


def upgrade(args: argparse.Namespace) -> int:
    cutoff = (datetime.now(timezone.utc) - QUARANTINE).strftime("%Y-%m-%dT%H:%M:%SZ")
    say("⚠ upgrade bypasses both scans: only releases older than 7 days are taken.",
        "  Prefer upgrade-safe.")
    status = run("uv", "sync", "--all-groups", "--upgrade", "--exclude-newer", cutoff)
    return 0 if status == 0 else 1


COMMANDS = {
    "audit": (audit, "OSV/GHSA known-advisory scan of uv.lock"),
    "scan": (scan, "GuardDog static analysis of every package in uv.lock (cached)"),
    "verify": (verify, "audit, then scan"),
    "upgrade-safe": (upgrade_safe, "upgrade only if both scans pass the candidate lock"),
    "upgrade": (upgrade, "upgrade with only a 7-day quarantine, bypassing both scans"),
}


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="supply-chain-guards",
        description="The supply-chain gate, run in the root of a repository locked with uv.",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for name, (_, help_text) in COMMANDS.items():
        sub = commands.add_parser(name, help=help_text, description=help_text)
        if name in ("scan", "verify", "upgrade-safe"):
            sub.add_argument(
                "--time-budget", type=float, metavar="SECONDS",
                help="stop starting GuardDog scans after SECONDS and exit 75; "
                     "completed scans are cached, so running it again continues")
            sub.add_argument(
                "--scan-timeout", type=float, metavar="SECONDS",
                help="kill any one GuardDog scan, or git fetch, after SECONDS (default "
                     f"{guarddog_cached.SCAN_TIMEOUT_SECONDS:g}; 0 waits forever, though "
                     "no one git call ever does)")
        if name == "audit":
            sub.add_argument(
                "--changed-since", metavar="REF",
                help="mark each accepted advisory as added, changed or unchanged since "
                     "REF, such as a pull request's base branch; the whole lock is "
                     "audited all the same")
        if name == "scan":
            sub.add_argument(
                "--changed-since", metavar="REF",
                help="scan what changed in uv.lock since REF, such as a pull "
                     "request's base branch, not the whole lock (see the README); "
                     "all of it if REF has no uv.lock")
    return parser.parse_args(argv)


def _terminated(signum, frame):
    # SIGTERM becomes an exception, so `finally` blocks run: a terminated
    # upgrade-safe removes its private copy just as an interrupted one does.
    raise SystemExit(143)


def main(argv: list[str]) -> int:
    args = _parse_args(argv)
    previous = signal.signal(signal.SIGTERM, _terminated)
    try:
        return COMMANDS[args.command][0](args)
    except Stop as stop:
        return stop.code
    finally:
        signal.signal(signal.SIGTERM, previous)


def cli() -> None:
    sys.exit(main(sys.argv[1:]))


if __name__ == "__main__":
    cli()
