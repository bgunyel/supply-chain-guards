"""What each line of a requirements export is, and the identity it is known by.

`uv export` writes a registry package as `name==version` and everything else
in some other form: a git URL, an archive URL, a path. Every line is one of

* a **registry pin**, which GuardDog fetches from PyPI;
* a **git source**, which is fetched at its locked commit and scanned;
* a **source that cannot be read**: an archive, or a path;
* the repository's **own code** (the project and its workspace members);
* or a line that is **not understood**.

Only own code is left out of what `parse_requirements` returns. Nothing else
is dropped: a line that was dropped is code nobody checked, passed in silence.

One identity
------------
A source's identity is used for the cache, the stored report, the waiver and
`--changed-since`. A version is not enough for anything but a registry pin: it
can stay the same while a git commit moves.

    registry         name==version
    git              name @ git+https://host/path@<commit>[#subdirectory=<dir>]
    URL archive      name @ https://host/path/file#sha256=<hash from uv.lock>
    local archive    name @ path:<path as in uv.lock>#sha256=<hash from uv.lock>
    local directory  name @ path:<path as in uv.lock>

`uv.lock` and the export spell one git source differently, so both are reduced
to these parts before the identity is built. No user, password, token or query
is part of one, or of anything else here that is shown: see `scrub`.

Which local lines are the repository's own is read from `uv.lock`: the root
package and the manifest's members, and only where they resolve inside the
repository. A leading `-` or `-e` proves nothing. Only a line that is a path is
looked up as one, and a `..` in it is left for the file system to apply: taken
as text, it can turn a URL, or a path through a link, into `.`. Without a lock no local line
can be told apart, so every one of them is reported.

An export can also leave a locked package out, and then there is no line to
judge. `not_exported` names each registry package the lock pins that no line
pins.

The export writes a path into its line unescaped, and drops some control
characters from it, so a path can make its own line read as another: a folder
named `. ; d` as the project. Each path in `uv.lock` that no line can be relied
on to carry (`_export_carries`) is reported from the lock instead, and no line
is matched against it.
"""
from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qs, unquote, urlsplit

from packaging.utils import canonicalize_name

# What `Source.kind` can be.
REGISTRY = "registry"
GIT = "git"
ARCHIVE = "archive"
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

    registry: frozenset[tuple[str, str]]
    keys: frozenset[str]

    def pins(self, source: Source) -> bool:
        if source.kind == REGISTRY:
            return (canonicalize_name(source.name), source.version) in self.registry
        return source.exact and source.key in self.keys


def scrub(text: str, secrets: Iterable[str] = ()) -> str:
    """`text` without any user, password, token or query, for showing.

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


def baseline(data: dict) -> Baseline:
    """Every identity a lock pins, leaving out what was never judged under it.

    That is the project and its members, which are left out quietly; a
    `virtual` package, which the export does not write; and a path the export
    cannot carry, which was never accepted as what it claims to be.
    """
    members = _members(data)
    unjudged = {(name, path) for name, kind, path, _, _ in _local_packages(data)
                if kind == "virtual" or not _export_carries(path)
                or _claims_own(name, kind, path, members)}
    registry, keys = set(), set()
    for name, source, package in _packages(data):
        if "git" in source:
            found = _locked_git(name, source["git"])
        elif "url" in source:
            found = _archive(name, _public_url(source["url"]), _locked_hash(package), "")
        elif kind := next((kind for kind in _LOCAL_KINDS if kind in source), None):
            if (name, str(PurePosixPath(source[kind]))) in unjudged:
                continue
            found = _local(name, source, package, "")
        else:
            if "version" in package:
                registry.add((name, str(package["version"])))
            continue
        if found.exact:
            keys.add(found.key)
    return Baseline(frozenset(registry), frozenset(keys))


def _registry_pins(data: dict) -> set[tuple[str, str]]:
    """(canonical name, version) of every registry package a lock pins.

    A registry package is anything whose source is not one of the other kinds,
    so that a kind nobody has heard of cannot be passed over. A `registry` key
    counts whatever stands beside it, since uv reads such an entry as a
    registry package. No entry is dropped either: a lock that cannot be read
    raises ValueError.
    """
    packages = data.get("package")
    if not isinstance(packages, list):
        raise ValueError("it has no package list")
    pins = set()
    for package in packages:
        if not isinstance(package, dict):
            raise ValueError("an entry in its package list is not a table")
        source = package.get("source")
        if (isinstance(source, dict) and "registry" not in source
                and any(kind in source for kind in _NOT_REGISTRY_KINDS)):
            continue
        name, version = package.get("name"), package.get("version")
        if not all(isinstance(value, str) and value for value in (name, version)):
            raise ValueError("a registry package in it has no name or no version")
        pins.add((canonicalize_name(name), version))
    return pins


def not_exported(lock: Path, found: list[Source]) -> list[str]:
    """`name==version` for every registry package `lock` pins and `found` lacks.

    `found` is what was read from that lock's export. A lock can hold two
    versions of one package, so both are compared, the name canonically.
    Raises OSError, ValueError or RecursionError for a lock that cannot be read.
    """
    locked = _registry_pins(tomllib.loads(lock.read_text(encoding="utf-8")))
    exported = {(canonicalize_name(source.name), source.version)
                for source in found if source.kind == REGISTRY}
    return sorted(printable(f"{name}=={version}") for name, version in locked - exported)


def _read_lock(path: Path | None) -> _Lock | None:
    if path is None:
        return None
    try:
        return _Lock(tomllib.loads(path.read_text()), path.parent)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, AttributeError,
            TypeError, KeyError) as exc:
        print(f"⚠ {path} could not be read ({type(exc).__name__}), so the repository's own "
              f"packages cannot be told from other local lines", flush=True)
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

    With a lock, also every path in it that the export cannot carry.
    """
    read = _read_lock(lock)
    found = (_classify(line, read) for line in path.read_text().splitlines())
    entries = [source for source in found if source is not None]
    return entries + (read.uncarried if read else [])
