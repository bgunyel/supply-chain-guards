"""Fetch a git source at its locked commit, ready to be scanned.

The URL can come from a pull request, so it is hostile input. What it names is
only fetched and checked out. Nothing in it is built, installed, imported or
run, and uv is not asked to do any of that either.

* Exactly the locked commit is fetched, and `HEAD` must then be that commit.
  No branch or tag is resolved, not even when the server refuses the commit.
* Only https and ssh, held to by `GIT_ALLOW_PROTOCOL` as well as by
  `sources`, which refuses anything else before it gets here.
* Nothing can prompt: git has no terminal or askpass, ssh runs in batch mode,
  and each git call is in a session of its own, with no terminal to open.
* No hooks, and every git call has a timeout that kills the whole group.
* git never works in a folder that holds the commit. Its repository and the
  folder it runs in stand apart from the checkout, into which it writes by
  path, so nothing it looks up by a relative path is looked up there. It is
  given the absolute entries of PATH.
* The machine's git configuration is otherwise left in place, so that a
  credential helper or an ssh key that serves uv serves this too. Its content
  filters are applied, with git running outside the checkout: one that depends
  on other files, or that fails, can give another result than where uv checks
  the source out.

What a checkout does not hold
-----------------------------
A submodule, a file kept in Git LFS and a symbolic link that leads out of the
checkout are all code, or can be, that is not here to be read. Each is
reported as not scanned. Links that lead out are removed first, because
GuardDog follows a link to a file and would read this machine's files.

What the scanner cannot reach
-----------------------------
GuardDog walks a checkout by absolute path, and passes over in silence what it
cannot open or what was never written. So a path too long for that is code that
is never read. A commit that lists one, or one too deep
to walk and remove, is refused before anything is written, and after the
checkout everything listed must be there to be walked.

How much a commit may hold
--------------------------
A tree can name the same subtree any number of times, so a few small objects
can expand until the disk is full. So a commit that lists too many files and
folders, or whose files add up to too much, is refused before anything is
written. The listing is judged as git prints it, since it too is as long as
the expanded tree. A folder's name is printed again in every path under it, so
the listing itself is limited, and only the start of a path is held while its
length is counted. The sizes are as listed: `.gitattributes` can make a file
larger as it is written, and what a server sends is limited only by time.
"""
from __future__ import annotations

import os
import re
import selectors
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Iterator
from contextlib import closing
from pathlib import Path

from supply_chain_guards.sources import GIT_SCHEMES, GitRef, printable, scrub

#: The longest any one git call may take, whatever `--scan-timeout` says.
GIT_TIMEOUT_SECONDS = 600.0

# Rules that did not run. The first cannot be waived: nothing is known about
# the source, so run it again. The rest can, for the exact source.
FETCH_FAILED = "git-fetch-failed"
ACCESS_REFUSED = "git-access-refused"
SUBMODULE = "git-submodule"
LFS = "git-lfs"
OUTWARD_LINK = "git-outward-link"
# The checkout was not read to the end, so it cannot be waived either.
SCAN_INCOMPLETE = "git-scan-incomplete"
# Nor was it here: some of it lies where the scanner cannot reach.
OUT_OF_REACH = "git-path-unreachable"
# Nor is anything checked out: the commit holds more than the gate writes.
TOO_LARGE = "git-too-large"

#: The most a commit may list, folders included, and the most its files may add
#: up to as listed: GuardDog's own limits for an archive it unpacks.
_MAX_ENTRIES = 100_000
_MAX_BYTES = 2 * 1024**3
#: The most the first listing may be, in bytes. A folder's name has no limit of
#: its own. No listing of `_MAX_ENTRIES` paths that can each be opened is half
#: as long.
_MAX_LISTING_BYTES = 1024**3
#: As much of a record of that listing as is held: all that git says of an
#: entry, and more of its path than a message shows.
_KEPT = 256

#: Folders in folders: more than any real project has, and few enough to
#: remove again, which holds a file open for each.
_MAX_DEPTH = 200

#: Facts about what a commit holds. They stay true, so a scan whose only errors
#: are these is cached like any other.
CONTENT_NOT_SCANNED = (SUBMODULE, LFS, OUTWARD_LINK)

#: What git and ssh say when a server will not let us in, or says there is no
#: such repository, which for a private one is the same answer. Anything not
#: listed here is taken to be a failure that running again may mend.
ACCESS_REFUSED_MESSAGES = tuple(re.compile(message) for message in (
    r"could not read (Username|Password) for",
    # What newer git says instead, `credential.interactive` being false.
    r"unable to get password from user",
    r"Authentication failed for",
    r"Permission denied \((publickey|password|keyboard-interactive)",
    r"repository '[^']*' not found",
    r"ERROR: Repository not found",
    r"you don't have permission to view it",
    r"The requested URL returned error: 403",
))

#: What says that the server does not have, or will not give, the commit.
MISSING_COMMIT_MESSAGES = ("not our ref", "unadvertised object")

_CONFIG = (
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.symlinks=true",
    "credential.interactive=false",
    "submodule.recurse=false",
    # An LFS pointer stays a pointer: its content is not fetched, and is
    # reported as not scanned.
    "filter.lfs.smudge=",
    "filter.lfs.process=",
    "filter.lfs.required=false",
)

#: Set by a git hook or a caller, and naming some other repository. All that
#: `git rev-parse --local-env-vars` lists, but for those that only carry
#: configuration, which is left in place.
_REPOSITORY_VARIABLES = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_IMPLICIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX",
    "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE", "GIT_REPLACE_REF_BASE",
)

#: The versions git-lfs reads as a pointer, any number of each.
_LFS_VERSIONS = ("https://git-lfs.github.com/spec/", "https://hawser.github.com/spec/",
                 "http://git-media.io/v/")
#: git-lfs judges a file by this much of its start, however long it is.
_LFS_HEAD_BYTES = 1024


class FetchError(Exception):
    """The source could not be fetched; `rule` says whether that can be waived."""

    def __init__(self, rule: str, message: str):
        super().__init__(message)
        self.rule = rule
        self.message = message


def _kill(proc: subprocess.Popen) -> None:
    """End git and whatever it started: ssh or a helper holds its pipes."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:  # pragma: no cover - something left the group
        pass


class _Git:
    """git with a repository of its own, nothing able to prompt, every call limited."""

    def __init__(self, own: Path, deadline: float | None):
        #: Where git runs, and its work tree: nothing is ever written there.
        self.directory = own / "work"
        self.directory.mkdir()
        self.deadline = deadline
        self.env = {key: value for key, value in os.environ.items()
                    if key not in _REPOSITORY_VARIABLES}
        self.env.update(
            GIT_DIR=str(own / "repository"),
            GIT_WORK_TREE=str(self.directory),
            GIT_ALLOW_PROTOCOL=":".join(GIT_SCHEMES),
            GIT_TERMINAL_PROMPT="0",
            GIT_ASKPASS="",
            SSH_ASKPASS="",
            SSH_ASKPASS_REQUIRE="never",
            GCM_INTERACTIVE="never",
            GIT_LFS_SKIP_SMUDGE="1",
            # Git's messages are read to tell a refusal from a failure.
            LC_ALL="C",
            LANGUAGE="C",
            # A relative entry would be read from the folder git runs in.
            PATH=os.pathsep.join(filter(os.path.isabs,
                                        self.env.get("PATH", os.defpath).split(os.pathsep))),
        )

    def _time_limit(self) -> float:
        """How long a git call that starts now may take."""
        limit = GIT_TIMEOUT_SECONDS
        if self.deadline is not None:
            limit = min(limit, max(self.deadline - time.monotonic(), 0.0))
        return limit

    def _start(self, args: tuple[str, ...], stdin: int, stdout) -> subprocess.Popen:
        argv = ["git", *(word for setting in _CONFIG for word in ("-c", setting)), *args]
        return subprocess.Popen(
            argv, cwd=self.directory, env=self.env, start_new_session=True,
            stdin=stdin, stdout=stdout, stderr=subprocess.PIPE,
        )

    def run(self, *args: str, stdin: bytes | None = None,
            stdout=subprocess.PIPE) -> tuple[int, bytes, str]:
        limit = self._time_limit()
        proc = self._start(args, subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                           stdout)
        try:
            out, err = proc.communicate(stdin, timeout=limit)
        except subprocess.TimeoutExpired:
            _kill(proc)
            raise _out_of_time(limit)
        except BaseException:
            # Ctrl-C does not reach a child in another session, so end it here.
            _kill(proc)
            raise
        return proc.returncode, out, err.decode("utf-8", errors="replace")

    def output(self, *args: str, stdin: bytes | None = None, stdout=subprocess.PIPE) -> bytes:
        status, out, err = self.run(*args, stdin=stdin, stdout=stdout)
        if status != 0:
            raise _failed(args[0], err)
        return out

    def stream(self, *args: str) -> Iterator[bytes]:
        """As `output`, but yield what git prints as it prints it.

        A caller that may stop before the end has to close this, which kills git.
        """
        limit = self._time_limit()
        end = time.monotonic() + limit
        said = bytearray()
        with self._start(args, subprocess.DEVNULL, subprocess.PIPE) as proc:
            try:
                # Both pipes are read, so that neither fills and stops git.
                with selectors.DefaultSelector() as pipes:
                    pipes.register(proc.stdout, selectors.EVENT_READ)
                    pipes.register(proc.stderr, selectors.EVENT_READ)
                    while pipes.get_map():
                        if (left := end - time.monotonic()) <= 0:
                            raise _out_of_time(limit)
                        for ready, _ in pipes.select(left):
                            if not (data := os.read(ready.fd, 1 << 16)):
                                pipes.unregister(ready.fileobj)
                            elif ready.fileobj is proc.stdout:
                                yield data
                            else:
                                said += data
                try:
                    proc.wait(max(end - time.monotonic(), 0.0))
                except subprocess.TimeoutExpired:
                    raise _out_of_time(limit) from None
            except BaseException:
                # Closing this, too: Python raises GeneratorExit at the yield.
                _kill(proc)
                raise
        if proc.returncode != 0:
            raise _failed(args[0], said.decode("utf-8", errors="replace"))

    def use_batch_mode_ssh(self) -> None:
        """Keep the ssh command the machine uses, and stop it asking anything."""
        command = self.env.get("GIT_SSH_COMMAND")
        if not command:
            configured = self.run("config", "--get", "core.sshCommand")[1]
            command = configured.decode("utf-8", errors="replace").strip()
        if not command:
            command = shlex.quote(self.env.get("GIT_SSH") or "ssh")
        try:
            program = shlex.split(command)[0]
        except (ValueError, IndexError):
            program = ""
        if Path(program).name == "ssh":
            command += " -o BatchMode=yes"
        self.env["GIT_SSH_COMMAND"] = command


def _last_said(stderr: str, secrets: tuple[str, ...] = ()) -> str:
    """The line of git's output that names what went wrong."""
    # A server frames what it says in empty and ruled `remote:` lines.
    lines = [line.strip() for line in stderr.splitlines()
             if not re.fullmatch(r"(?:\s*remote:)?[\s=*#-]*", line)]
    named = [line for line in lines if line.startswith(("fatal:", "error:", "ERROR:"))]
    chosen = (named or lines or ["(no output)"])[0]
    # Git ends an ssh failure the same way whatever ssh said before it.
    if chosen == "fatal: Could not read from remote repository." and lines[0] != chosen:
        chosen = next((line for line in lines if not line.startswith("Warning:")), chosen)
    return scrub(chosen, secrets)[:300]


def _out_of_time(limit: float) -> FetchError:
    return FetchError(FETCH_FAILED, f"no result after {limit:.3g}s; git killed. Run it again")


def _failed(command: str, stderr: str) -> FetchError:
    return FetchError(FETCH_FAILED, f"git {command} failed: {_last_said(stderr)}")


def _fetch_error(stderr: str, secrets: tuple[str, ...]) -> FetchError:
    """Why a fetch failed, as a rule that can or cannot be waived."""
    if any(message in stderr for message in MISSING_COMMIT_MESSAGES):
        return FetchError(FETCH_FAILED, "the server does not have the locked commit")
    # The server's own lines too, marked `remote:`: GitLab refuses in one.
    for line in stderr.splitlines():
        if any(message.search(line) for message in ACCESS_REFUSED_MESSAGES):
            return FetchError(ACCESS_REFUSED, (
                "access refused, or the repository does not exist or is private: "
                f"{scrub(line.strip(), secrets)[:300]}"))
    return FetchError(FETCH_FAILED,
                      f"git fetch failed: {_last_said(stderr, secrets)}. Run it again")


def _listing(paths: list[str]) -> str:
    shown = ", ".join(printable(path) for path in sorted(paths)[:5])
    return shown + (f" and {len(paths) - 5} more" if len(paths) > 5 else "")


def _is_lfs_pointer(head: bytes) -> bool:
    """Whether git-lfs would take a file that starts so for a pointer.

    It trims what surrounds the text, and lets `ext-` lines stand before the
    `version` line. Wider than git-lfs where it matters less: a pointer broken
    further down is taken for one too.
    """
    for line in head.decode("utf-8", errors="replace").strip().splitlines():
        if line and not line.startswith("ext-"):
            key, _, value = line.partition(" ")
            return key == "version" and value.startswith(_LFS_VERSIONS)
    return False


def _parsed(chunks: Iterable[bytes],
            kept: int = _KEPT) -> Iterator[tuple[list[bytes], bytes, int, int]]:
    """(what is said of it, path, its length, its "/") of each entry in `ls-tree -z` output.

    No more than `kept` bytes of a record are held, and the path given ends
    there; its length and its "/" are those of the whole. A record is never
    joined up again as it grows, which would cost the square of its length.
    """
    start, length, slashes = bytearray(), 0, 0
    for chunk in chunks:
        for number, piece in enumerate(chunk.split(b"\0")):
            if number:  # A NUL stood before this piece, so a record has ended.
                about, _, path = bytes(start).partition(b"\t")
                yield about.split(), path, length - len(about) - 1, slashes
                start.clear()
                length = slashes = 0
            start += piece[:kept - len(start)]
            length += len(piece)
            slashes += piece.count(b"/")


def _at_most(listing: Iterable[bytes], limit: int) -> Iterator[bytes]:
    """The listing as it comes, refused once it is more than `limit` bytes."""
    read = 0
    for chunk in listing:
        read += len(chunk)
        if read > limit:
            raise FetchError(TOO_LARGE, (
                f"not scanned: git's listing of the commit is more than {limit:,} bytes"))
        yield chunk


def _entries(git: _Git, revision: str) -> Iterator[tuple[bytes, bytes, bytes]]:
    """(mode, object, path) of all a commit lists.

    By way of a file: with long paths it is large even within the limits on
    what a commit may hold, which are checked before anything is checked out.
    """
    with tempfile.TemporaryFile() as listing:
        git.output("ls-tree", "-r", "-z", revision, stdout=listing)
        listing.seek(0)
        chunks = iter(lambda: listing.read(1 << 16), b"")
        for (mode, _, oid), path, _, _ in _parsed(chunks, sys.maxsize):  # whole paths
            yield mode, oid, path


def _shown(path: bytes) -> str:
    """The start of a path, which can be of any length."""
    return printable(path[:60].decode("utf-8", errors="replace")) + "…" * (len(path) > 60)


def _out_of_reach(path: bytes, length: int, folders: int) -> FetchError:
    return FetchError(OUT_OF_REACH, (
        f"not scanned: the scanner cannot reach {_shown(path)} "
        f"(length {length}, folders {folders})"))


def _refuse_before_writing(git: _Git, into: Path) -> None:
    """Before anything is written: too much of it, or a path too long or too deep.

    Judged as git prints the listing, which is as long as the expanded tree and
    not as the objects it is made of. Git is killed at the first refusal.
    """
    # PATH_MAX counts the closing NUL, and a "/" joins the two.
    room = os.pathconf(into, "PC_PATH_MAX") - len(os.fsencode(into)) - 2
    entries = size_listed = 0
    # -t lists the folders too: folders of folders can be any number with no file.
    with closing(git.stream("ls-tree", "-r", "-t", "-l", "-z", "FETCH_HEAD")) as listing:
        records = _parsed(_at_most(listing, _MAX_LISTING_BYTES))
        for (_, kind, _, size), path, length, folders in records:
            entries += 1
            if entries > _MAX_ENTRIES:
                raise FetchError(TOO_LARGE, (
                    f"not scanned: the commit holds more than {_MAX_ENTRIES:,} files and folders"))
            if kind == b"tree":
                continue  # Only counted: nothing is written for one but what it holds.
            if kind != b"commit":  # A submodule has no size, and nothing is written of it.
                if not size.isdigit():  # "BAD", for an object git does not have
                    raise FetchError(FETCH_FAILED, (
                        f"git gives no size for an object the commit names: {_shown(path)}"))
                size_listed += int(size)
                if size_listed > _MAX_BYTES:
                    raise FetchError(TOO_LARGE, (
                        "not scanned: the commit's files add up to more than "
                        f"{_MAX_BYTES:,} bytes as listed"))
            if length > room or folders > _MAX_DEPTH:
                raise _out_of_reach(path, length, folders)


def _require_reached(into: Path, entries: list[tuple[bytes, bytes, bytes]]) -> None:
    """Everything listed must turn up in a walk like the scanner's.

    Whatever the reason it would not: the walk says nothing of what it skips.
    """
    root = os.fsencode(into)
    walked = {os.path.join(folder, name) for folder, folders, files in os.walk(root)
              for name in (*folders, *files)}
    for _, _, path in entries:
        full = os.path.join(root, path)
        if full not in walked or not os.path.lexists(full):
            raise _out_of_reach(path, len(path), path.count(b"/"))


def _tree(git: _Git, entries: list[tuple[bytes, bytes, bytes]]) -> tuple[list[str], list[str]]:
    """The paths of the commit's submodules, and of its LFS pointers."""
    submodules, files = [], []
    for mode, oid, path in entries:
        name = path.decode("utf-8", errors="replace")
        if mode == b"160000":
            submodules.append(name)
        elif mode != b"120000":
            files.append((oid, name))

    # The committed bytes, not the checked out ones, which a `.gitattributes`
    # can re-encode. By way of a file: together they are as large as the tree.
    pointers = []
    with tempfile.TemporaryFile() as blobs:
        git.output("cat-file", "--batch", stdin=b"".join(oid + b"\n" for oid, _ in files),
                   stdout=blobs)
        blobs.seek(0)
        for _, name in files:
            size = int(blobs.readline().split()[-1])
            head = blobs.read(min(size, _LFS_HEAD_BYTES))
            if _is_lfs_pointer(head):
                pointers.append(name)
            blobs.seek(size - len(head) + 1, os.SEEK_CUR)
    return submodules, pointers


def _remove_links(checkout: Path) -> list[str]:
    """Remove every link that leads out or nowhere; name those that led out.

    All are judged before any is removed, since one can lead through another.
    A link to something inside stays: what it leads to is scanned either way.
    """
    root = os.path.realpath(checkout)
    links = [os.path.join(folder, name)
             for folder, folders, files in os.walk(checkout)
             for name in [*folders, *files]
             if os.path.islink(os.path.join(folder, name))]
    outward = [link for link in links
               if not os.path.realpath(link).startswith(root + os.sep)
               and os.path.realpath(link) != root]
    # A dangling link fails every rule that walks over it.
    for link in {*outward, *(link for link in links if not os.path.exists(link))}:
        os.unlink(link)
    return [os.path.relpath(link, checkout) for link in outward]


def checkout(source: GitRef, into: Path, deadline: float | None) -> dict[str, str]:
    """Put the locked commit's files in `into`, and say what is not among them.

    Returns {rule: message} for content that cannot be scanned. Raises
    FetchError when there is nothing to scan.
    """
    into.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="guarddog-cached-git-own-") as own:
        git = _Git(Path(own), deadline)
        # An empty template: none of the machine's hooks are copied in.
        git.output("init", "-q", "--template=")
        git.use_batch_mode_ssh()
        status, _, err = git.run("fetch", "-q", "--depth", "1", "--no-tags",
                                 "--", source.url, source.commit)
        if status != 0:
            raise _fetch_error(err, source.secrets)
        _refuse_before_writing(git, into)
        head = git.output("rev-parse", "--verify", "FETCH_HEAD^{commit}").decode().strip()
        if head != source.commit:
            raise FetchError(FETCH_FAILED,
                             f"what was fetched is {head[:40]}, not the locked commit")
        # Written from outside: git reads the index, and `into` only by name.
        git.output("read-tree", head)
        git.output("checkout-index", "-q", "-a", "-f", f"--prefix={into}{os.sep}")
        entries = list(_entries(git, head))
        submodules, pointers = _tree(git, entries)
    _require_reached(into, entries)
    outward = _remove_links(into)

    not_scanned = {}
    if submodules:
        not_scanned[SUBMODULE] = (f"submodules are not fetched, so not scanned: "
                                  f"{_listing(submodules)}")
    if pointers:
        not_scanned[LFS] = f"Git LFS content is not fetched, so not scanned: {_listing(pointers)}"
    if outward:
        not_scanned[OUTWARD_LINK] = (f"symbolic links that lead out of the checkout are not "
                                     f"followed: {_listing(outward)}")
    return not_scanned
