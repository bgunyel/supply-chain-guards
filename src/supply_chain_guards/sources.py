"""What each line of a requirements export is, and the identity it is known by.

`uv export` writes a registry package as `name==version` and everything else
in some other form: a git URL, an archive URL, a path. Every line is one of

* a **registry pin**, which GuardDog fetches from PyPI;
* a **release that is not PyPI's**, which is not scanned: see below;
* a **git source**, which is fetched at its locked commit and scanned;
* a **source that cannot be read**: an archive, or a path;
* the repository's **own code** (the project and its workspace members);
* or a line that is **not understood**.

Only own code is left out of what `parse_requirements` returns. Nothing else
is dropped: a line that was dropped is code nobody checked, passed in silence.

Whose release
-------------
The export writes `name==version` whatever `uv.lock` takes it from, and
GuardDog reads PyPI's release of those two. So each registry entry of the lock
is judged on its own, and is PyPI's only when

* its source is one registry, `https://pypi.org/simple`, with or without a
  trailing slash, and nothing else; and
* every file it lists, and it lists one, is at a file URL of
  `files.pythonhosted.org`, is named for that package and version, and has a
  sha256.

The URLs count by themselves: uv installs from the URL the lock writes, another
project's file included. The rule is read off the lock and asks PyPI nothing,
so it does not show that PyPI lists that file with that hash today. A hash that
is not the file's fails the install.

Anything else is not scanned. Another index with a sha256 on every file can be
waived, for that index and those hashes. No other case can.

One identity
------------
A source's identity is used for the cache, the stored report, the waiver and
`--changed-since`. A version is not enough for anything but PyPI's release: it
can stay the same while a git commit moves.

    PyPI release     name==version
    another index    name==version @ registry+<index>#files-sha256=<digest>
    git              name @ git+https://host/path@<commit>[#subdirectory=<dir>]
    URL archive      name @ https://host/path/file#sha256=<hash from uv.lock>
    local archive    name @ path:<path as in uv.lock>#sha256=<hash from uv.lock>
    local directory  name @ path:<path as in uv.lock>

`uv.lock` and the export spell one git source differently, so both are reduced
to these parts before the identity is built. The user, password or token before
a URL's host is part of none, and is not shown, nor is a query (`scrub`). A path
is kept, with any token written into it.

`--changed-since` compares a PyPI release by each file's name and hash as well:
it is unchanged only if one entry of the base, of that name and version and
itself PyPI's release by the rule above, lists every file it lists now. An entry
the gate refuses vouches for nothing, so repairing one gets it scanned.

Which local lines are the repository's own is read from `uv.lock`: the root
package and the manifest's members, and only where they resolve inside the
repository. A leading `-` or `-e` proves nothing. Only a line that is a path is
looked up as one, and a `..` in it is left for the file system to apply: taken
as text, it can turn a URL, or a path through a link, into `.`. Without a lock no local line
can be told apart, so every one of them is reported.

An export can also leave a locked package out, and then there is no line.
Its entry is judged all the same, and `not_exported` names each registry package the lock pins that no line
pins.

The export writes a path into its line unescaped, and drops some control
characters from it, so a path can make its own line read as another: a folder
named `. ; d` as the project. Each path in `uv.lock` that no line can be relied
on to carry (`_export_carries`) is reported from the lock instead, and no line
is matched against it.
"""
from __future__ import annotations

import hashlib
import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qs, unquote, urlsplit

from packaging.utils import canonicalize_name, parse_sdist_filename, parse_wheel_filename
from packaging.version import Version

# What `Source.kind` can be.
REGISTRY = "registry"
GIT = "git"
ARCHIVE = "archive"
INDEX = "index"
DIRECTORY = "directory"
UNKNOWN = "unknown"

# Why a source is not scanned, named as the rule that did not run. The first
# can be waived for that exact source; the others cannot, because there is no
# exact source to waive or because fetching it would be unsafe.
UNREADABLE = "source-unreadable"
UNIDENTIFIED = "source-unidentified"
NOT_UNDERSTOOD = "line-not-understood"
REFUSED = "git-source-refused"

#: The only protocols a git source is fetched over.
GIT_SCHEMES = ("https", "ssh")

#: A full SHA-1 commit hash: no branch, tag or abbreviation.
COMMIT_RE = re.compile(r"[0-9a-fA-F]{40}")

#: PyPI, the one index whose releases GuardDog reads. uv keeps a trailing slash
#: that a project's configuration has, and lower-cases the host and drops
#: `:443` itself, so any other spelling is another index.
PYPI_INDEXES = ("https://pypi.org/simple", "https://pypi.org/simple/")

# A file as PyPI serves it, its name captured. Matched against the text of the
# lock in full, and never taken apart first: parsers disagree about odd input.
_PYPI_FILE_RE = re.compile(
    r"https://files\.pythonhosted\.org/packages/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}/"
    r"([^/\\?#\s]+)")
_SHA256_RE = re.compile(r"sha256:[0-9a-f]{64}")
# What a file's name from a lock may hold to be shown: nothing that a user,
# password or query of a URL is told apart by.
_SHOWN_NAME_RE = re.compile(r"[A-Za-z0-9._+!-]+")

#: The way out of a PyPI entry with a file that is not PyPI's.
_WAY_OUT = ("Find out how this entry got into uv.lock; then `uv lock --upgrade-package "
            "{name}` or `uv lock --upgrade` lists PyPI's files in it. One that is PyPI's "
            "own, under a name this rule refuses, stays refused")

#: Said of a PyPI entry with no file. uv writes some itself: upgrading is no way out.
_NO_FILE = ("uv.lock names PyPI and lists no file for it. uv writes such an entry itself "
            "when a marker rules out every wheel of a release with no sdist, and upgrading "
            "then changes nothing. If that is not why, find out how this entry got into "
            "uv.lock")

#: The longest file name that is parsed. Parsing a wheel's name costs the cube of
#: the number of its tags, and no usual file system stores a longer one.
_LONGEST_NAME = 255

# A line comes from a lock that a pull request can write, so no pattern here may
# cost more than the line's length: two neighbours that could share the same
# characters between them make it cost the square, or double with each repeat.
_NAME = r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\]\s*)?"
# Whatever follows a marker's `;` is the marker's.
_REGISTRY_RE = re.compile(_NAME + r"==\s*([^\s;]+)(?:\s*;.*|(?:\s+--hash[= ]\S+)*)")
_REFERENCE_RE = re.compile(_NAME + r"@\s*(\S+)")
_EDITABLE_RE = re.compile(r"(?:-e|--editable)(?:\s+|=)")
_HASHES_RE = re.compile(r"--hash[= ]\S+(?:\s+--hash[= ]\S+)*")


@dataclass(frozen=True)
class GitRef:
    """What to fetch for a git source."""

    url: str  # as fetched: an ssh URL keeps its user name, which ssh needs
    commit: str
    secrets: tuple[str, ...] = ()  # to be taken out of anything git says


@dataclass(frozen=True)
class Source:
    """One requirement that is not the repository's own code."""

    kind: str
    key: str  # the identity, safe to show
    line: str  # the line to write when the requirements are cut down
    name: str = ""
    version: str = ""  # registry only
    problem: tuple[str, str] | None = None  # (rule, message) when not scanned
    git: GitRef | None = None
    #: (file name, hash) of each file of a PyPI release. None without a lock.
    files: frozenset[tuple[str, str]] | None = None

    @property
    def path_only(self) -> bool:
        """Whether a waiver for it covers a path and not any content."""
        return self.kind == DIRECTORY and self.exact

    @property
    def exact(self) -> bool:
        """Whether `key` identifies it, so that it can be found in another lock."""
        return self.problem is None or self.problem[0] == UNREADABLE


@dataclass(frozen=True)
class Baseline:
    """What one `uv.lock` pins, to tell what another adds to it."""

    #: The files of each entry that is PyPI's release, by (canonical name, version).
    registry: dict[tuple[str, str], list[frozenset[tuple[str, str]]]]
    keys: frozenset[str]

    def pins(self, source: Source) -> bool:
        if source.kind == REGISTRY:
            entries = self.registry.get((canonicalize_name(source.name), source.version), [])
            # A file taken away adds nothing that could be installed.
            return source.files is not None and any(source.files <= held for held in entries)
        return source.exact and source.key in self.keys


def scrub(text: str, secrets: Iterable[str] = ()) -> str:
    """`text` for showing, without the user information or query of a URL.

    A token written into a URL's path stays.

    Text quoted from git or from a line nobody understood can hold anything, so
    control characters go too.
    """
    for secret in sorted(secrets, key=len, reverse=True):
        # A `user@` goes as a whole, so that a URL it stood in still reads as one.
        text = text.replace(secret, "" if secret.endswith("@") else "***")
    # The user information of a URL, then its query, then `user@host:path`.
    # A server's words can come here, at any length: each pattern stops where
    # the next match of it could start.
    text = re.sub(r"(?<=://)[^/\s'\"]*@", "", text)
    text = re.sub(r"(://(?:(?!://)[^\s'\"?#])*)\?[^\s'\"#]*", r"\1", text)
    text = re.sub(r"(?<![^\s'\"/@])([^\s'\"/@]+)@(?=[A-Za-z0-9.\-\[\]]+[:/])",
                  _without_user, text)
    return printable(text)


def _without_user(match: re.Match) -> str:
    """What stays of `user:password@` before a host: a `key=` that led to it."""
    led = match[1]
    colon = led.find(":")
    return led[:led.rfind("=", 0, colon if colon >= 0 else len(led)) + 1]


def printable(text: str) -> str:
    """`text` with nothing in it that a terminal would act on."""
    return "".join(c if c.isprintable() else "?" for c in text)


# --- git ------------------------------------------------------------------------

def _secrets(parts) -> tuple[str, ...]:
    """What must not be repeated from this URL, as written and as decoded."""
    found = [parts.password, parts.query]
    user = parts.username
    pairs = []
    if user:
        pairs.append(f"{user}@")
        # `git` is what ssh logs in as, and part of `git-upload-pack` besides.
        if user != "git":
            found.append(user)
    values = [value for value in found if value]
    return tuple(sorted({*pairs, *values, *map(unquote, values)}))


def _git_source(name: str, url: str, commit: str, subdirectory: str, line: str) -> Source:
    """The git source these parts name, refused if it must not be fetched."""
    name = canonicalize_name(name)
    refused = None
    secrets: tuple[str, ...] = ()
    try:
        parts = urlsplit(url)
        host, port, secrets = parts.hostname, parts.port, _secrets(parts)
    except ValueError:
        parts, host, port, refused = None, None, None, "its URL cannot be read"

    if refused is None:
        if url.startswith("-") or parts.scheme not in GIT_SCHEMES:
            refused = f"only {' and '.join(GIT_SCHEMES)} are fetched"
        elif not host or host.startswith("-") or (parts.username or "").startswith("-"):
            refused = "its URL has no host, or a host or user that starts with '-'"
        elif not url.isprintable():
            refused = "its URL holds a control character"
        elif not COMMIT_RE.fullmatch(commit):
            refused = "it is not locked to a full 40-character commit hash"

    if refused is not None:
        shown = scrub(f"{url}@{commit}" if commit else url, secrets)
        return Source(GIT, f"{name} @ git+{shown}", line, name,
                      problem=(REFUSED, f"not fetched: {refused}"))

    commit = commit.lower()
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    public = f"{parts.scheme}://{netloc}{parts.path}"
    fetched = public
    if parts.scheme == "ssh" and parts.username:
        fetched = f"ssh://{parts.username}@{netloc}{parts.path}"
    key = f"{name} @ git+{public}@{commit}"
    if subdirectory:
        key += f"#subdirectory={printable(subdirectory)}"
    return Source(GIT, key, line, name, git=GitRef(fetched, commit, secrets))


def _git_line(name: str, reference: str, line: str) -> Source:
    """`git+<url>@<commit>[#subdirectory=<dir>]`, as the export writes it."""
    base, _, fragment = reference.removeprefix("git+").partition("#")
    # The '@' before the commit is after the host: the one in `user@host` is not it.
    head = re.match(r"[^:/]*://[^/]*", base)
    start = head.end() if head else 0
    path, separator, commit = base[start:].rpartition("@")
    if not separator:
        path, commit = commit, ""
    # Percent-encoded here, where `uv.lock` has it form-encoded: `+` is itself.
    subdirectory = ""
    for item in fragment.split("&"):
        key, _, value = item.partition("=")
        if key == "subdirectory":
            subdirectory = unquote(value)
    return _git_source(name, base[:start] + path, commit, subdirectory, line)


def _locked_git(name: str, locked: str) -> Source:
    """`<url>?subdirectory=<dir>&tag=<tag>#<commit>`, as `uv.lock` writes it.

    A `rev`, `tag` or `branch` is not part of the identity: the commit is.
    """
    base, _, commit = locked.partition("#")
    url, _, query = base.partition("?")
    subdirectory = parse_qs(query).get("subdirectory", [""])[0]
    return _git_source(name, url, commit, subdirectory, "")


# --- archives and paths --------------------------------------------------------

def _public_url(url: str) -> str:
    """A URL without its user information, query or fragment."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return scrub(url)
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}"


def _locked_hash(package: dict) -> str | None:
    """The one hash `uv.lock` records for an archive, as `sha256=<hex>`."""
    items = [package.get("sdist"), *package.get("wheels", [])]
    hashes = {item["hash"] for item in items if isinstance(item, dict) and item.get("hash")}
    return hashes.pop().replace(":", "=", 1) if len(hashes) == 1 else None


def _archive(name: str, where: str, digest: str | None, line: str) -> Source:
    """An archive is named by its place and its hash, or cannot be named exactly."""
    if digest is None:
        return Source(ARCHIVE, printable(f"{name} @ {where}"), line, name, problem=(
            UNIDENTIFIED, "not scanned: an archive with no hash in uv.lock"))
    return Source(ARCHIVE, printable(f"{name} @ {where}#{digest}"), line, name, problem=(
        UNREADABLE, "not scanned: GuardDog is not run on an archive from here"))


def _local(name: str, source: dict, package: dict, line: str) -> Source:
    """A path dependency: an archive, or a directory."""
    if "path" in source:
        return _archive(name, f"path:{source['path']}", _locked_hash(package), line)
    path = next(source[kind] for kind in ("directory", "editable", "virtual") if kind in source)
    return Source(DIRECTORY, printable(f"{name} @ path:{path}"), line, name, problem=(
        UNREADABLE, "not scanned: a directory that is not the project or a workspace member"))


# --- registry releases ---------------------------------------------------------

def _from_registry(source: object) -> bool:
    """Whether an entry with this `source` counts as a registry package.

    Every one does whose source is not exactly one of the other kinds, so that
    a kind nobody has heard of, or two kinds, cannot be passed over. uv writes
    a URL's `subdirectory` beside it, which is no second kind.
    """
    if not isinstance(source, dict):
        return True
    kinds = set(source) - ({"subdirectory"} if "url" in source else set())
    return not (len(kinds) == 1 and kinds <= set(_NOT_REGISTRY_KINDS))


def _listed_packages(data: dict) -> list:
    """What a lock lists as packages: none where it has no list at all.

    uv writes none for a workspace root with no members.
    """
    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise ValueError("it has no package list")
    return packages


def _registry_entry(package: object) -> tuple[str, str, dict] | None:
    """(canonical name, version, entry) of a registry package, None for another.

    Raises ValueError for an entry that cannot be read.
    """
    if not isinstance(package, dict):
        raise ValueError("an entry in its package list is not a table")
    if not _from_registry(package.get("source")):
        return None
    name, version = package.get("name"), package.get("version")
    if not all(isinstance(value, str) and value for value in (name, version)):
        raise ValueError("a registry package in it has no name or no version")
    return canonicalize_name(name), version, package


def _registry_entries(data: dict):
    """`_registry_entry` of every registry package a lock pins.

    No entry is dropped: a lock that cannot be read raises ValueError.
    """
    return filter(None, map(_registry_entry, _listed_packages(data)))


def _listed_files(package: dict) -> list[tuple[str, str, object]]:
    """(list, place in the entry, table) of each file a registry entry lists.

    Whatever stands where a file or a list of files should is one too, to be
    refused rather than passed over.
    """
    listed = [("sdist", "sdist", package["sdist"])] if "sdist" in package else []
    wheels = package.get("wheels", [])
    if not isinstance(wheels, list):
        return [*listed, ("wheel", "wheels", wheels)]
    return listed + [("wheel", f"wheel {number}", table)
                     for number, table in enumerate(wheels, 1)]


def _file_name(table: object) -> str | None:
    """The file a table names, if that much is safe to show.

    The last part of its URL or path, decoded once, unless that URL is a host
    and nothing after it, where the part would be the host with whatever user
    and password stand before it.
    """
    if not isinstance(table, dict):
        return None
    where = table.get("url") or table.get("path") or table.get("filename")
    if not isinstance(where, str):
        return None
    where = re.split(r"[?#]", where, maxsplit=1)[0]
    host = re.match(r"(?:[A-Za-z][A-Za-z0-9+.-]*:)?//", where)
    if host and "/" not in where[host.end():]:
        return None
    name = unquote(where.rpartition("/")[2])
    return name if _SHOWN_NAME_RE.fullmatch(name) else None


def _held(package: dict) -> frozenset[tuple[str, str]]:
    """(file name, hash) of every file of an entry that passed the file rule.

    For comparing only, and never shown: no file may drop out of it for having
    a name that is not safe to show.
    """
    return frozenset((unquote(table["url"].rpartition("/")[2]), table["hash"])
                     for _, _, table in _listed_files(package))


def _is_sha256(digest: object) -> bool:
    return isinstance(digest, str) and bool(_SHA256_RE.fullmatch(digest))


def _parsed_version(version: str) -> Version | None:
    try:
        return Version(version)
    except ValueError:
        return None


def _refused_file(listed: str, table: object, name: str,
                  locked: Version | None) -> str | None:
    """Why one file of an entry is not one PyPI hosts for this release.

    `locked` is the entry's version, None for one that does not parse. It is read
    once for the entry: per file, the cost would be its length times their number.
    """
    if not isinstance(table, dict):
        return "it is not a table"
    url = table.get("url")
    if not isinstance(url, str):
        return "it has no URL"
    match = _PYPI_FILE_RE.fullmatch(url)
    if not match:
        return "its URL is not a file URL of files.pythonhosted.org"
    filename = unquote(match[1])  # once
    if not filename.isprintable() or any(c in "%/\\" or c.isspace() for c in filename):
        return "its name decodes to one with %, a slash, a space or a control character"
    if len(filename) > _LONGEST_NAME:
        return f"its name is longer than {_LONGEST_NAME} characters"
    wheel = listed == "wheel"
    try:
        found = (parse_wheel_filename if wheel else parse_sdist_filename)(filename)
    except ValueError:
        return f"its name is not that of {'a wheel' if wheel else 'an sdist'}"
    if found[0] != name:
        return "it is a file of another project"
    if found[1] != locked:
        return "it is a file of another version"
    if not _is_sha256(table.get("hash")):
        return "it has no sha256 hash"
    return None


def _may_hold_a_secret(text: str) -> bool:
    """Whether what is not clearly a URL reads like one with a user or query."""
    return "?" in text or "@" in text.partition(":")[2]


def _shown_index(index: object) -> str | None:
    """An index as it may be shown and named, or None for one that cannot be.

    A URL loses its user information, query and fragment, its host's capitals
    and a trailing slash; uv leaves a query token in the lock. A path stays.
    """
    if not isinstance(index, str) or not index:
        return None
    if "://" not in index and not index.startswith("//"):
        return None if _may_hold_a_secret(index) else printable(index)
    try:
        parts = urlsplit(index)
        # Raises for `user:pass?…`, which reads as a host with a port otherwise.
        parts.port
    except ValueError:
        return None
    if not parts.netloc and _may_hold_a_secret(parts.path):
        return None
    host = parts.netloc.rpartition("@")[2].lower()
    scheme = f"{parts.scheme}:" if parts.scheme else ""
    return printable(f"{scheme}//{host}{parts.path.rstrip('/')}")


def _not_scanned(name: str, version: str, key: str, rule: str, message: str) -> Source:
    return Source(INDEX, key, f"{name}=={version}", name, version,
                  problem=(rule, f"not scanned: {message}"))


def _judge(name: str, version: str, package: dict) -> Source:
    """One registry entry: PyPI's release, or why it is not scanned."""
    pin = printable(f"{name}=={version}")
    source = package.get("source")
    source = source if isinstance(source, dict) else {}
    index = _shown_index(source.get("registry"))
    key = f"{pin} @ {f'registry+{index}' if index else 'no registry'}"
    if set(source) != {"registry"} or index is None:
        return _not_scanned(name, version, key, UNIDENTIFIED, (
            "uv.lock does not give it one registry that can be shown, and nothing else, "
            "as its source. "
            "Find out how this entry got into uv.lock"))
    files = _listed_files(package)
    if source["registry"] not in PYPI_INDEXES:
        return _other_index(name, version, key, files)

    locked = _parsed_version(version)
    bad = [(_file_name(table), place, why) for listed, place, table in files
           if (why := _refused_file(listed, table, name, locked))]
    if files and not bad:
        return Source(REGISTRY, pin, pin, name, version, files=_held(package))
    if not files:
        return _not_scanned(name, version, key, UNIDENTIFIED, _NO_FILE)
    said = [f"{filename or place}: {why}" for filename, place, why in bad]
    return _not_scanned(name, version, key, UNIDENTIFIED, "\n          ".join(
        ["uv.lock names PyPI, and lists files that do not pass for PyPI's of this release",
         *said, _WAY_OUT.format(name=printable(name))]))


def _other_index(name: str, version: str, key: str, files: list) -> Source:
    """A release from another index, named by that index and its files' hashes."""
    hashes = [table.get("hash") if isinstance(table, dict) else None for _, _, table in files]
    if not files or not all(map(_is_sha256, hashes)):
        return _not_scanned(name, version, key, UNIDENTIFIED, (
            "uv.lock takes it from another index than PyPI, and lists no file, or one "
            "without a sha256, so nothing says which files those are"))
    digest = hashlib.sha256("".join(f"{h}\n" for h in sorted(set(hashes))).encode())
    listed = [f"{_file_name(table) or place}  {table['hash']}"
              for _, place, table in files]
    return _not_scanned(name, version, f"{key}#files-sha256={digest.hexdigest()}", UNREADABLE,
                        "\n          ".join(
                            ["uv.lock takes it from another index than PyPI, and GuardDog "
                             "reads PyPI's release. Its files:", *listed]))


def _unproven(entry: Source, why: str) -> Source:
    """A pin of the export that nothing says is PyPI's."""
    return _not_scanned(entry.name, entry.version, printable(entry.key), UNIDENTIFIED, why)


# --- uv.lock ----------------------------------------------------------------------

_LOCAL_KINDS = ("path", "directory", "editable", "virtual")

#: The `source` kinds that are not a release from a registry.
_NOT_REGISTRY_KINDS = ("git", "url", *_LOCAL_KINDS)


def _export_carries(path: str) -> bool:
    """Whether the line the export writes for `path` can be read back as it.

    What would not come back: a control character, which the export drops or
    which splits the line; any space but the plain one, which reading strips;
    a space or a backslash at the end, which goes the same way; and `;` after a
    space, where the marker is taken to start.
    """
    return (path.isprintable() and not path.endswith((" ", "\\"))
            and not re.search(r"\s;(\s|$)", path))


def _claims_own(name: str, kind: str, path: str, members: set[str]) -> bool:
    """Whether a lock calls this package the project or a workspace member.

    Whether it is one also takes that it lies inside the repository.
    """
    return kind != "path" and (path == "." or name in members)


def _members(data: dict) -> set[str]:
    manifest = data.get("manifest")
    return {canonicalize_name(member) for member in (manifest or {}).get("members", [])}


def _local_packages(data: dict):
    """(name, kind, path, source, package) for every local package in a lock."""
    for name, source, package in _packages(data):
        kind = next((kind for kind in _LOCAL_KINDS if kind in source), None)
        if kind is not None and "git" not in source and "url" not in source:
            yield name, kind, str(PurePosixPath(source[kind])), source, package


def _packages(data: dict) -> list[tuple[str, dict, dict]]:
    """(canonical name, source, package) for every package in a lock."""
    found = []
    for package in data.get("package", []):
        if isinstance(package, dict) and "name" in package:
            source = package.get("source")
            found.append((canonicalize_name(package["name"]),
                          source if isinstance(source, dict) else {}, package))
    return found


class _Lock:
    """What the current `uv.lock` says about the lines of its export."""

    def __init__(self, data: dict, root: Path):
        root = root.resolve()
        members = _members(data)
        self.own: set[str] = set()
        self.local: dict[str, tuple[str, dict, dict]] = {}
        self.urls: dict[tuple[str, str], tuple[str, dict]] = {}
        #: Entries to report whatever the export says.
        self.uncarried: list[Source] = []
        #: Each registry entry, judged, by (canonical name, version).
        self.judged: dict[tuple[str, str], list[Source]] = {}
        for name, version, package in _registry_entries(data):
            self.judged.setdefault((name, version), []).append(_judge(name, version, package))
        for name, source, package in _packages(data):
            if "url" in source:
                self.urls[name, source["url"]] = (name, package)
        for name, kind, path, source, package in _local_packages(data):
            if not _export_carries(path):
                self.uncarried.append(replace(
                    _local(name, source, package, ""), problem=(UNIDENTIFIED, (
                        "not scanned: the export cannot carry this path, so no line can "
                        "be told to be it. Rename it"))))
                continue
            resolved = (root / path).resolve()
            inside = resolved == root or root in resolved.parents
            if inside and _claims_own(name, kind, path, members):
                self.own.add(path)
            else:
                self.local[path] = (name, source, package)

    def releases(self, entries: list[Source]) -> list[Source]:
        """`entries`, their registry pins told by what this lock says of each.

        A pin is scanned once for the entries of it that are PyPI's. Every
        entry that is not is added, whatever the export says.
        """
        told, done = [], set()
        for entry in entries:
            pin = (canonicalize_name(entry.name), entry.version)
            if entry.kind != REGISTRY:
                told.append(entry)
            elif pin not in self.judged:
                told.append(_unproven(entry, "uv.lock has no registry entry for this pin"))
            elif pin not in done:
                done.add(pin)
                told.extend(dict.fromkeys(
                    replace(entry, files=found.files)
                    for found in self.judged[pin] if found.kind == REGISTRY))
        refused = (found for entries_ in self.judged.values() for found in entries_
                   if found.kind != REGISTRY)
        return told + list(dict.fromkeys(refused))


def baseline(data: dict) -> Baseline:
    """Every identity a lock vouches for, leaving out what was never judged under it.

    That is the project and its members, which are left out quietly; a
    `virtual` package, which the export does not write; a path the export
    cannot carry, which was never accepted as what it claims to be; and a
    registry entry that the gate refuses or cannot read. None of those vouches
    for anything.

    Raises ValueError for a lock whose packages are not a list.
    """
    members = _members(data)
    unjudged = {(name, path) for name, kind, path, _, _ in _local_packages(data)
                if kind == "virtual" or not _export_carries(path)
                or _claims_own(name, kind, path, members)}
    registry: dict[tuple[str, str], list[frozenset[tuple[str, str]]]] = {}
    keys = set()
    for package in _listed_packages(data):
        try:
            entry = _registry_entry(package)
        except ValueError:
            continue
        if entry is None:
            continue
        name, version, _ = entry
        found = _judge(*entry)
        if found.kind == REGISTRY:
            registry.setdefault((name, version), []).append(found.files)
        elif found.exact:
            keys.add(found.key)
    for name, source, package in _packages(data):
        if _from_registry(source):
            continue
        if "git" in source:
            found = _locked_git(name, source["git"])
        elif "url" in source:
            found = _archive(name, _public_url(source["url"]), _locked_hash(package), "")
        else:
            kind = next(kind for kind in _LOCAL_KINDS if kind in source)
            if (name, str(PurePosixPath(source[kind]))) in unjudged:
                continue
            found = _local(name, source, package, "")
        if found.exact:
            keys.add(found.key)
    return Baseline(registry, frozenset(keys))


def _registry_pins(data: dict) -> set[tuple[str, str]]:
    """(canonical name, version) of every registry package a lock pins."""
    return {(name, version) for name, version, _ in _registry_entries(data)}


def not_exported(lock: Path, found: list[Source]) -> list[str]:
    """`name==version` for every registry package `lock` pins and `found` lacks.

    `found` is what was read from that lock's export. A lock can hold two
    versions of one package, so both are compared, the name canonically.
    Raises OSError, ValueError or RecursionError for a lock that cannot be read.
    """
    data = tomllib.loads(lock.read_text(encoding="utf-8"))
    # Elsewhere a lock with no list pins nothing. Here it is not taken for one:
    # nothing then says that the export is whole.
    if "package" not in data:
        raise ValueError("it has no package list")
    locked = _registry_pins(data)
    exported = {(canonicalize_name(source.name), source.version)
                for source in found if source.kind == REGISTRY}
    return sorted(printable(f"{name}=={version}") for name, version in locked - exported)


def _read_lock(path: Path | None) -> _Lock | None:
    if path is None:
        return None
    try:
        return _Lock(tomllib.loads(path.read_text()), path.parent)
    except (OSError, ValueError, RecursionError, AttributeError, TypeError, KeyError) as exc:
        print(f"⚠ {path} could not be read ({type(exc).__name__}), so the repository's own "
              f"packages cannot be told from other local lines, nor any pin from another "
              f"than PyPI's", flush=True)
        return None


# --- the requirements file --------------------------------------------------------

def _is_path(text: str) -> bool:
    """Whether a line is a path, as the export writes one."""
    return text in (".", "..") or text.startswith(("./", "../", "/", "file:"))


def _local_path(text: str) -> str:
    """The path a line or a `file:` URL names, or "" for none.

    Only `.` parts and doubled slashes are taken out. `..` stays: after a link
    it is not what it looks like, so only the file system can apply it.
    """
    if text.startswith("file:"):
        try:
            text = unquote(urlsplit(text).path)
        except ValueError:
            return ""
    # Not `.` for nothing: that is where the project is.
    return str(PurePosixPath(text)) if text else ""


def _classify(raw: str, lock: _Lock | None) -> Source | None:
    """What one line is. None for what is not an entry, and for own code."""
    line = raw.strip().removesuffix("\\").rstrip()
    if not line or line.startswith("#") or _HASHES_RE.fullmatch(line):
        return None

    pin = _REGISTRY_RE.fullmatch(line.split("#", 1)[0].strip())
    if pin:
        name, version = pin.group(1).lower(), pin.group(2)
        return Source(REGISTRY, f"{name}=={version}", f"{name}=={version}", name, version)

    body = _EDITABLE_RE.sub("", line, count=1) if _EDITABLE_RE.match(line) else line
    editable = body != line
    uncommented = re.sub(r"(^|\s)#.*$", "", body).rstrip()
    unmarked = re.split(r"\s;\s", uncommented)[0].strip()
    is_path = _is_path(unmarked) or (editable and "://" not in body)
    # A path is written as it is, so `#` in one is not a comment: look for the
    # path in the lock before taking any part of the line for one. A line that
    # names a URL is never looked up, whatever its text would normalise to.
    if lock is not None and is_path:
        for candidate in (body, re.split(r"\s;\s", body)[0], unmarked):
            path = _local_path(candidate)
            if path in lock.own:
                return None
            if path in lock.local:
                return _local(*lock.local[path], line)

    reference = _REFERENCE_RE.fullmatch(unmarked)
    if reference:
        name, url = reference.group(1), reference.group(2)
        if url.startswith("git+"):
            return _git_line(name, url, line)
        if url.startswith(("https://", "http://")):
            written = url.partition("#")[0]
            locked = lock.urls.get((canonicalize_name(name), written)) if lock else None
            return _archive(canonicalize_name(name), _public_url(url),
                            _locked_hash(locked[1]) if locked else None, line)
        if url.startswith("file:"):
            path = _local_path(url)
            if lock is not None and path in lock.own:
                return None
            if lock is not None and path in lock.local:
                return _local(*lock.local[path], line)

    if is_path:
        return Source(UNKNOWN, scrub(line), line, problem=(
            UNIDENTIFIED, "not scanned: a local path that no uv.lock accounts for"))
    return Source(UNKNOWN, scrub(line), line, problem=(
        NOT_UNDERSTOOD, "not scanned: not a line this gate understands"))


def parse_requirements(path: Path, lock: Path | None = None) -> list[Source]:
    """Every entry of a requirements file that is not the repository's own code.

    With a lock, each pin is told by whose release it is, and every registry
    entry that is not PyPI's and every path the export cannot carry is an entry
    too. Without one, a pin is taken for PyPI's.
    """
    read = _read_lock(lock)
    found = (_classify(line, read) for line in path.read_text().splitlines())
    entries = [source for source in found if source is not None]
    if lock is None:
        return entries
    if read is None:
        # An entry of its own too: the lock fails the run whatever it exports.
        unread = Source(UNKNOWN, lock.name, "", problem=(
            UNIDENTIFIED, "not scanned: what it locks cannot be read"))
        return [_unproven(entry, "uv.lock cannot be read")
                if entry.kind == REGISTRY else entry for entry in entries] + [unread]
    return read.releases(entries) + read.uncarried
