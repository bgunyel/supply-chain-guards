"""The private copy `upgrade-safe` resolves and scans, and what it refuses.

Until both scans have passed, uv is not asked to lock anything in the
repository: what it needs to resolve is copied to a private folder, and only the
lock that was scanned comes back. The copy has to give the resolution what the
repository gives it. Where that is not certain, the run refuses (`Refused`) and
says why: it never resolves to something else in silence.

`survey` reads the repository once: every file the copy will hold, by its path
in the repository. `private_copy` writes those bytes out, `candidate` reads the
lock uv left there, `changes` says what has become different in the repository
since, and `adopt` replaces uv.lock in one step, after a `last_look` at it.

Nothing is run from the copy's folder. Every tool the run starts is started in
the repository, where today's command starts them, and is told where the copy is
(see `Copy`). Much is decided by the folder a process is started in: what uv
reads against it, and what a version manager's shim on PATH picks from there up.

What uv reads, and where, was measured on uv 0.12.5.
"""
from __future__ import annotations

import glob
import os
import re
import secrets
import stat
import subprocess
import tempfile
import tomllib
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from itertools import takewhile
from pathlib import Path, PurePosixPath
from typing import Callable, Iterator
from urllib.parse import unquote, urlsplit

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

LOCK_NAME = "uv.lock"
PROJECT_FILE = "pyproject.toml"
SETTINGS_FILE = "uv.toml"
#: What uv reads at the root beside the lock and the project file.
ROOT_FILES = (SETTINGS_FILE, ".python-version", ".python-versions")

#: The start of the name of the file that is renamed over uv.lock. A run killed
#: at that instant leaves it. Nothing ever reads one.
SHORT_LIVED = f"{LOCK_NAME}.upgrade-safe-"

#: The metadata uv builds a package to learn, when `dynamic` names it.
BUILT_FIELDS = ("version", "dependencies", "optional-dependencies", "requires-python")

#: Environment variables uv reads as a path. The copy's uv is given
#: `UV_PROJECT_ENVIRONMENT` made absolute, and `UV_PROJECT` and `UV_WORKING_DIR`
#: must lead to the repository, so none of the three is here.
PATH_VARIABLES = (
    "UV_CACHE_DIR", "UV_CONFIG_FILE", "UV_PYTHON_INSTALL_DIR", "UV_PYTHON_CACHE_DIR",
    "UV_PYTHON_BIN_DIR", "UV_CREDENTIALS_DIR", "NETRC", "SSL_CERT_FILE", "SSL_CLIENT_CERT",
    "HOME", "CONDA_PREFIX",
)
#: The same, holding several.
PATH_LIST_VARIABLES = ("SSL_CERT_DIR", "UV_PYTHON_SEARCH_PATH", "XDG_CONFIG_DIRS")
#: Each variable that names an index or a find-links place, with what splits it.
INDEX_VARIABLES = {
    "UV_INDEX": None, "UV_DEFAULT_INDEX": None, "UV_INDEX_URL": None,
    "UV_EXTRA_INDEX_URL": None, "UV_FIND_LINKS": ",",
}

_REMOTE = ("http://", "https://")
#: What a direct reference or a source starts with when it is on another machine.
#: Anything else, a bare path too, is taken for a place on this one.
_REMOTE_REFERENCES = ("http:", "https:", "ssh:", "git:", "git+http:", "git+https:", "git+ssh:",
                      "git+git:")
_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
#: The one way to write a path relative to the project in a direct reference.
_PROJECT_ROOT_RE = re.compile(r"(?:file:/*)?\$\{PROJECT_ROOT\}([^#?]*)")
_INDEX_NAME_RE = re.compile(r"^[\w.-]+=")


class Refused(Exception):
    """The copy could differ from the repository, so nothing is resolved."""


class Unsound(Exception):
    """The copy, or the lock uv left in it, is not what it has to be."""


def _table(value: object, key: str) -> dict:
    found = value.get(key) if isinstance(value, dict) else None
    return found if isinstance(found, dict) else {}


def _strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _tables(value: object) -> list[dict]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _within(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


def _is_set(name: str) -> bool:
    """Whether a variable that uv reads as a flag is on."""
    return os.environ.get(name, "").lower() in ("1", "true", "yes", "on", "y", "t")


def _readable_toml(path: Path) -> dict | None:
    """A file above the repository, or of the user: None where it says nothing.

    uv passes over one it cannot parse, or reports it itself.
    """
    try:
        return tomllib.loads(path.read_bytes().decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return None


def _is_remote(url: str) -> bool:
    return url.lower().startswith(_REMOTE_REFERENCES)


def _needs_a_build(requirement: str) -> bool:
    """Whether uv cannot read this requirement of a project, and so builds it.

    A requirement uv cannot parse, and a direct reference to a relative path,
    are both read only by building the project that states them.
    """
    try:
        url = Requirement(requirement).url
    except InvalidRequirement:
        return True
    if url is None or _is_remote(url) or _PROJECT_ROOT_RE.match(url):
        return False
    if url.lower().startswith("file:"):
        return not url[len("file:"):].startswith("/")
    return not url.startswith("/")


@dataclass
class Survey:
    """What the copy will hold, read from the repository at one time."""

    root: str
    #: Each file of the copy: its bytes, and where the repository has them.
    files: dict[str, tuple[bytes, str]] = field(default_factory=dict)
    #: Each folder of the copy that is there whether or not a file is in it.
    folders: dict[str, str] = field(default_factory=dict)
    #: What uv reads from the repository itself, so compared and not copied.
    watched: dict[str, tuple[bytes, str]] = field(default_factory=dict)
    #: The folders that `members` match, hold something and are no package: each
    #: with the folder of the workspace whose `members` they are.
    passed_over: dict[str, str] = field(default_factory=dict)
    #: The members uv finds in the repository's workspace, where it can say.
    members: frozenset[str] | None = None

    def state(self) -> dict[str, object]:
        return {**self.passed_over, **self.folders, **self.watched, **self.files}

    def write(self, project: Path) -> None:
        """Write the copy, and check that all of it is there."""
        project.mkdir()
        for name in sorted(self.folders):
            (project / name).mkdir(parents=True, exist_ok=True)
        for name, (content, _) in self.files.items():
            (project / name).parent.mkdir(parents=True, exist_ok=True)
            _write_new(project / name, content)
        missing = [name for name in self.folders if not (project / name).is_dir()]
        missing += [name for name, (content, _) in self.files.items()
                    if not _holds(project / name, content)]
        if missing:
            raise Unsound(f"The private copy is missing {', '.join(sorted(missing))}, so "
                          f"nothing was resolved.")


def _holds_a_file(folder: str) -> bool:
    """Whether anything but folders is in `folder`, at any depth."""
    def cannot(exc: OSError) -> None:
        raise exc

    return any(names or any(os.path.islink(os.path.join(at, inner)) for inner in folders)
               for at, folders, names in os.walk(folder, onerror=cannot))


def _as_uv_prints(path: str) -> str:
    """`path` as uv writes it, a byte that is not UTF-8 replaced."""
    return os.fsencode(path).decode("utf-8", "replace")


def _without_redirection() -> dict[str, str]:
    """The environment, less what would send uv to another project or folder."""
    return {name: value for name, value in os.environ.items()
            if name not in ("UV_PROJECT", "UV_WORKING_DIR")}


def _uv_in(root: str, folder: str, *argv: str,
           env: dict[str, str] | None = None) -> str | None:
    """What uv says about the project in `folder`, asked from the repository."""
    return _uv_says("--project", folder, *argv, env=env or _without_redirection(), cwd=root)


def _workspace_members(root: str, folder: str,
                       env: dict[str, str] | None = None) -> frozenset[str] | None:
    """The members `uv workspace list` finds for `folder`, relative to it.

    Each is spelled as uv spells it: a member reached through a link keeps the
    link's name, which is the name the copy has a folder at. None when it fails:
    uv cannot read the workspace, or is too old to say.
    """
    said = _uv_in(root, folder, "workspace", "list", "--paths", env=env)
    if said is None:
        return None
    real = _as_uv_prints(os.path.realpath(folder))
    return frozenset(os.path.relpath(line, real) for line in said.split("\n"))


def _write_new(path: Path, content: bytes) -> None:
    """Write a file that is not there yet: nothing is written through a link."""
    with open(path, "xb") as handle:
        handle.write(content)


def _holds(path: Path, content: bytes) -> bool:
    try:
        return path.read_bytes() == content
    except OSError:
        return False


class _Walk:
    """One reading of the repository, following what uv would follow."""

    def __init__(self, root: Path):
        self.root = os.path.realpath(root)
        self.found = Survey(self.root)
        #: (folder, how it was reached, the name it is depended on by).
        self.queue: list[tuple[str, str, str]] = []
        #: Each folder read, and whether more than its project file was.
        self.done: dict[str, bool] = {}
        self.metadata: list[dict] = []
        #: What the settings say of uv's cache, each from the first source to say
        #: it: whether it is off, and (where, folder) for the folder.
        self.no_cache: bool | None = None
        self.cache_dir: tuple[str, str] | None = None

    # --- refusing ------------------------------------------------------------------

    def refuse(self, message: str) -> None:
        raise Refused(message)

    def outside(self, declared: str, where: str) -> None:
        self.refuse(f"{where} declares {declared}, which leads outside the repository. The "
                    f"private copy holds nothing from outside it.")

    def absolute(self, declared: str, path: str, where: str) -> None:
        if any(_within(form, self.root)
               for form in (os.path.realpath(path), os.path.normpath(path))):
            self.refuse(f"{where} declares {declared}, an absolute path back into the "
                        f"repository, which would not lead into the private copy. Write it "
                        f"as a relative path.")
        self.outside(declared, where)

    def contained(self, name: str, declared: str, where: str) -> str:
        """`name`, refused when a link in it leads out of the repository."""
        if not _within(os.path.realpath(os.path.join(self.root, name)), self.root):
            self.refuse(f"{where} declares {declared}, which leads outside the repository "
                        f"through a link. The copy follows no link out of it.")
        return name

    def relative(self, declared: str, base: str, where: str) -> str:
        """The path in the repository that `declared` in `base` names.

        `..` is taken out as uv takes it out, from the text of the path.
        """
        if os.path.isabs(declared):
            self.absolute(declared, declared, where)
        name = os.path.normpath(os.path.join(base, declared))
        if name == ".." or name.startswith("../"):
            self.outside(declared, where)
        return self.contained(name, declared, where)

    # --- reading files -------------------------------------------------------------

    def read(self, name: str) -> tuple[bytes, str] | None:
        """The bytes of a file and where they are, or None when nothing is there."""
        path = os.path.join(self.root, name)
        if not os.path.lexists(path):
            return None
        real = os.path.realpath(path)
        if not _within(real, self.root):
            self.refuse(f"{name} is a link that leads outside the repository. The copy "
                        f"follows no link out of it.")
        try:
            if not stat.S_ISREG(os.stat(path).st_mode):
                self.refuse(f"{name} is not a file, so it cannot be copied.")
            content = Path(path).read_bytes()
        except OSError as exc:
            self.refuse(f"{name} cannot be read ({exc.strerror}), so it cannot be copied.")
        return content, os.path.relpath(real, self.root)

    def copy(self, name: str) -> bytes | None:
        read = self.read(name)
        if read is None:
            return None
        self.found.files[name] = read
        return read[0]

    def toml(self, content: bytes, name: str) -> dict:
        try:
            return tomllib.loads(content.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            self.refuse(f"{name} cannot be read ({exc}), so what uv needs of it is unknown.")

    # --- what a file declares ------------------------------------------------------

    def index(self, value: object, where: str) -> None:
        """Refuse an index or a find-links place that is not on another machine."""
        if isinstance(value, str) and value and not value.lower().startswith(_REMOTE):
            self.refuse(f"{where} declares {value}, a local package folder or local index. "
                        f"What uv locks from one has no hash, so upgrade-safe could not "
                        f"pass it. Serve the packages over http or https, or depend on the "
                        f"files by path.")

    def settings(self, table: dict, where: str) -> None:
        """What a `uv.toml`, or a `[tool.uv]` table, names that is a place."""
        for key in ("index-url", "extra-index-url", "find-links"):
            value = table.get(key)
            for item in value if isinstance(value, list) else [value]:
                self.index(item, where)
        for index in _tables(table.get("index")):
            self.index(index.get("url"), where)
        for key in ("dev-dependencies", "constraint-dependencies", "override-dependencies",
                    "build-constraint-dependencies"):
            self.references(_strings(table.get(key)), where)
        for entry in _tables(table.get("dependency-metadata")):
            self.references(_strings(entry.get("requires-dist")), where)

    def cache(self, table: dict, where: str) -> None:
        """Note what one source of settings says of the cache.

        The sources are given in uv's order. uv takes `cache-dir` and `no-cache`
        apart, each from the first source that sets it, `false` included.
        """
        if self.no_cache is None and isinstance(table.get("no-cache"), bool):
            self.no_cache = table["no-cache"]
        if self.cache_dir is None and isinstance(table.get("cache-dir"), str):
            self.cache_dir = (where, table["cache-dir"])

    def cache_outside(self) -> None:
        """Refuse a cache that uv would write in the repository.

        uv reads a relative `cache-dir` against the folder it runs in, `~` and
        all. The variables come before any file.
        """
        if (os.environ.get("UV_CACHE_DIR") or _is_set("UV_NO_CACHE") or self.no_cache
                or self.cache_dir is None):
            return
        where, folder = self.cache_dir
        if not os.path.isabs(folder):
            self.refuse(f"{where} sets cache-dir to the relative path {folder}, so uv would "
                        f"write its cache in the repository. Make it absolute, or set "
                        f"UV_CACHE_DIR.")

    def references(self, requirements: list[str], where: str) -> None:
        """Follow the direct references of these requirements that name a file.

        A requirement uv cannot read is left for uv: it fails on it, or builds
        the project that states it, which `build` refuses.
        """
        for requirement in requirements:
            try:
                parsed = Requirement(requirement)
            except InvalidRequirement:
                continue
            if parsed.url is not None and not _is_remote(parsed.url):
                self.local_url(parsed.url, where, parsed.name)

    def local_url(self, url: str, where: str, package: str) -> None:
        """A reference to a place on this machine: a path, or a `file:` URL."""
        rooted = _PROJECT_ROOT_RE.match(url)
        if rooted:
            # uv expands PROJECT_ROOT to what the variable says, and without one
            # to the folder it runs in, whichever file the reference stands in.
            # Both mean the root of the repository here, or the run refuses. uv
            # keeps the spelling, so a link to the root is another place to it.
            said = os.environ.get("PROJECT_ROOT")
            if said is not None and os.path.normpath(said) != self.root:
                self.refuse(f"{where} declares {url}, and PROJECT_ROOT is set to {said!r}, "
                            f"not the repository's root, so uv would expand it to that. "
                            f"Unset it.")
            path = unquote(rooted[1]).lstrip("/") or "."
            self.depend(self.relative(path, ".", where), package)
            return
        if "${" in url:
            self.refuse(f"{where} declares {url}, with a variable in it, so where it leads "
                        f"in the private copy is unknown.")
        path = (unquote(urlsplit(url.removeprefix("git+")).path)
                if _SCHEME_RE.match(url) else url)
        if os.path.isabs(path):
            self.absolute(url, path, where)

    def depend(self, name: str, package: str) -> None:
        """A path dependency at `name`: a folder to read, or a file to copy."""
        path = os.path.join(self.root, name)
        if os.path.isdir(path):
            self.found.folders[name] = os.path.relpath(os.path.realpath(path), self.root)
            self.queue.append((name, "dependency", package))
        else:
            # A missing one stays missing in the copy, and uv says so.
            self.copy(name)

    def sources(self, table: dict, base: str, where: str) -> None:
        for package, source in table.items():
            for item in source if isinstance(source, list) else [source]:
                if not isinstance(item, dict):
                    continue
                if isinstance(item.get("path"), str):
                    name = self.relative(item["path"], base, where)
                    self.depend(name, package)
                for key in ("url", "git"):
                    if isinstance(item.get(key), str) and not _is_remote(item[key]):
                        self.local_url(item[key], where, package)

    def members(self, base: str, workspace: dict) -> None:
        """Read every folder a workspace's `members` match, as uv globs them.

        `exclude` is matched as uv matches it: a `*` there crosses a `/`.
        """
        where = os.path.normpath(os.path.join(base, PROJECT_FILE))
        excluded = [os.path.normpath(item) for item in _strings(workspace.get("exclude"))]
        # An absolute pattern names the repository's folders, never the copy's.
        for pattern in (*_strings(workspace.get("members")), *excluded):
            if os.path.isabs(pattern):
                self.absolute(pattern, pattern, where)
        for pattern in _strings(workspace.get("members")):
            full = os.path.normpath(os.path.join(base, pattern))
            if full == ".." or full.startswith("../"):
                self.outside(pattern, where)
            search = os.path.normpath(os.path.join(glob.escape(base), pattern))
            for match in sorted(glob.glob(search, root_dir=self.root, recursive=True,
                                          include_hidden=True)):
                name = os.path.normpath(match)
                if name == "." or not os.path.isdir(os.path.join(self.root, name)):
                    continue
                if any(fnmatchcase(os.path.relpath(name, base), item) for item in excluded):
                    continue
                if os.path.lexists(os.path.join(self.root, name, PROJECT_FILE)):
                    self.contained(name, pattern, where)
                    self.queue.append((name, "member", ""))
                elif not os.path.basename(name).startswith("."):
                    self.contained(name, pattern, where)
                    # uv passes over one with no file anywhere in it, so the
                    # copy, which does not have it, comes to the same.
                    if _holds_a_file(os.path.join(self.root, name)):
                        self.found.passed_over[name] = base

    def workspaces(self, root_document: dict | None) -> None:
        """Ask uv, in the repository, about what the copy cannot show it.

        Which folder it takes as the workspace root: `above` says so for what
        it reads of the folders above, and uv is asked too, where it can say.

        uv passes over a folder that `members` match and that is no package by
        its ignore files, which depend on much the copy does not hold, and fails
        on any other. So the copy holds none of them, and uv here has to say
        that it passes over each.
        """
        for base in sorted(set(self.found.passed_over.values())):
            if _workspace_members(self.root, os.path.join(self.root, base)) is None:
                name = next(name for name, held in self.found.passed_over.items()
                            if held == base)
                self.refuse(f"{name} is matched by `members` and has no {PROJECT_FILE}. The "
                            f"private copy does not hold it, and `uv workspace list` here "
                            f"does not say that uv passes over it: it fails, or this uv is "
                            f"too old to have it. Add it to `exclude`, or remove it.")
        if isinstance(_table(_table(root_document, "tool"), "uv").get("workspace"), dict):
            self.found.members = _workspace_members(self.root, self.root)
        if root_document is not None:
            root = _uv_in(self.root, self.root, "workspace", "dir")
            if root is not None and root != _as_uv_prints(self.root):
                self.refuse(f"uv takes {root} as the workspace root, not this folder, and "
                            f"would lock there.")

    def holds_no_stray_file(self) -> None:
        """A folder that is no package must not come to hold files in the copy.

        uv passes over one here that holds only links. In the copy each link is
        what it leads to, so uv would find files there and fail.
        """
        for name in sorted(self.found.passed_over):
            if any(file.startswith(f"{name}/") for file in self.found.files):
                self.refuse(f"{name} is matched by `members` and has no {PROJECT_FILE}, and "
                            f"the private copy would hold files in it, so uv would not pass "
                            f"over it there. Add it to `exclude`.")

    def stated(self, package: str, version: str | None) -> bool:
        """Whether `dependency-metadata` states this package, so uv builds nothing.

        The entry has to have the name and a version: the static version of the
        package, or, where it has none, the version of the only entry for the
        name, which is then certain to be the one uv takes.
        """
        entries = [entry for entry in self.metadata
                   if isinstance(entry.get("name"), str)
                   and canonicalize_name(entry["name"]) == canonicalize_name(package)]
        versions = [entry.get("version") for entry in entries]
        if version is None:
            return len(versions) == 1 and isinstance(versions[0], str)
        try:
            return any(isinstance(item, str) and Version(item) == Version(version)
                       for item in versions)
        except InvalidVersion:
            return False

    def build(self, document: dict, name: str, how: str, depended_as: str) -> None:
        """Refuse a package whose metadata uv would have to build it for.

        A build can read any file, so no copy is known to be complete.
        """
        where = os.path.normpath(os.path.join(name, PROJECT_FILE))
        project = document.get("project")
        if not isinstance(project, dict):
            if how == "dependency" and not self.stated(depended_as, None):
                self.refuse(f"{where}: {depended_as} has no static metadata, so uv would "
                            f"build it to learn it. {_STATE_IT}")
            return
        dynamic = _strings(project.get("dynamic"))
        fields = [key for key in BUILT_FIELDS if key in dynamic]
        reasons = [f"`dynamic` names {key}" for key in fields]
        if ("dependencies" not in project and "dependencies" not in dynamic
                and _table(_table(document, "tool"), "poetry").get("dependencies")):
            reasons.append("its dependencies are only in [tool.poetry]")
        for key, requirements in (
                ("dependencies", _strings(project.get("dependencies"))),
                *(("optional-dependencies", _strings(group)) for group
                  in _table(project, "optional-dependencies").values())):
            reasons += [f"uv cannot read {requirement!r} in {key} without a build"
                        for requirement in requirements if _needs_a_build(requirement)]
        if not reasons:
            return
        package = project.get("name") if isinstance(project.get("name"), str) else depended_as
        version = project.get("version") if "version" not in dynamic else None
        if not self.stated(package, version if isinstance(version, str) else None):
            self.refuse(f"{where}: uv would build {package} for its metadata "
                        f"({'; '.join(reasons)}). {_STATE_IT}")

    # --- the walk ------------------------------------------------------------------

    def folder(self, name: str, how: str, depended_as: str) -> None:
        path = os.path.normpath(os.path.join(name, PROJECT_FILE))
        content = self.copy(path)
        if content is None:
            if how == "dependency":
                self.without_project_file(name, depended_as)
            return
        document = self.toml(content, path)
        settings = _table(_table(document, "tool"), "uv")
        workspace = settings.get("workspace")
        # A project file on the way to a package only marks where a workspace
        # could be: unless it declares one, uv takes nothing else from it.
        if how == "ancestor" and not isinstance(workspace, dict):
            return
        self.settings(settings, path)
        self.sources(_table(settings, "sources"), name, path)
        project = _table(document, "project")
        for requirements in (project.get("dependencies"),
                             *_table(project, "optional-dependencies").values(),
                             *_table(document, "dependency-groups").values()):
            self.references(_strings(requirements), path)
        self.build(document, name, how, depended_as)
        if isinstance(workspace, dict):
            self.members(name, workspace)

    def without_project_file(self, name: str, depended_as: str) -> None:
        legacy = [os.path.join(name, item) for item in ("setup.py", "setup.cfg")]
        if not any(os.path.lexists(os.path.join(self.root, item)) for item in legacy):
            return  # not a Python project, as uv says
        if not self.stated(depended_as, None):
            self.refuse(f"{name}: {depended_as} has no static metadata, so uv would build "
                        f"it to learn it. {_STATE_IT}")
        for item in legacy:
            self.copy(item)

    def follow(self) -> None:
        while self.queue:
            name, how, depended_as = self.queue.pop(0)
            fully = how != "ancestor"
            if name in self.done and (self.done[name] or not fully):
                continue
            self.done[name] = fully
            self.folder(name, how, depended_as)
            if name == ".":
                continue
            for parent in PurePosixPath(name).parents:
                if parent != PurePosixPath(".") and os.path.lexists(
                        os.path.join(self.root, parent, PROJECT_FILE)):
                    self.queue.append((str(parent), "ancestor", ""))

    # --- outside the files of the project ------------------------------------------

    def environment(self) -> None:
        """What an environment variable would lead elsewhere from the copy."""
        if _is_set("UV_FROZEN"):
            self.refuse("UV_FROZEN is set, so `uv lock` would only look at the lock that is "
                        "there, resolve nothing and report success. Unset it.")
        working = os.environ.get("UV_WORKING_DIR") or "."
        working = os.path.realpath(os.path.join(self.root, working))
        for name, folder in (("UV_WORKING_DIR", working),
                             ("UV_PROJECT", os.path.join(working, os.environ.get("UV_PROJECT")
                                                         or "."))):
            if os.environ.get(name) and os.path.realpath(folder) != self.root:
                self.refuse(f"{name} leads to another folder than the repository's root, "
                            f"{self.root}. Unset it.")
        # The first of these that is set is the one `tempfile` tries, and asking
        # it would write a probe there.
        name, value = next(((name, os.environ[name]) for name in ("TMPDIR", "TEMP", "TMP")
                            if os.environ.get(name)), ("", ""))
        if value and _within(os.path.realpath(os.path.join(self.root, value)), self.root):
            self.refuse(f"{name} puts the temporary directory inside the repository, "
                        f"where the private copy must not be.")
        if _within(os.path.realpath(tempfile.gettempdir()), self.root):
            self.refuse("The temporary directory lies inside the repository, where the "
                        "private copy must not be. Set TMPDIR to a folder outside it.")
        self.relative_variables()
        for name, separator in INDEX_VARIABLES.items():
            for item in os.environ.get(name, "").split(separator):
                self.index(_INDEX_NAME_RE.sub("", item.strip()), name)

    def relative_variables(self) -> None:
        values = [(name, os.environ.get(name, "")) for name in PATH_VARIABLES]
        values += [(name, item) for name in PATH_LIST_VARIABLES
                   for item in os.environ.get(name, "").split(os.pathsep)]
        url = os.environ.get("UV_PYTHON_DOWNLOADS_JSON_URL", "")
        if not _SCHEME_RE.match(url):
            values.append(("UV_PYTHON_DOWNLOADS_JSON_URL", url))
        python = os.environ.get("UV_PYTHON", "")
        # A version or a name is not a path, unless something here has that name.
        if python and (os.sep in python or python.startswith((".", "~"))
                       or os.path.exists(os.path.join(self.root, python))):
            values.append(("UV_PYTHON", python))
        for name, value in values:
            if value and not os.path.isabs(value):
                self.refuse(f"{name} holds the relative path {value}, which would lead "
                            f"elsewhere from the private copy. Make it absolute, or unset it.")

    def user_settings(self) -> None:
        """The settings uv reads that are not the project's own."""
        config_file = os.environ.get("UV_CONFIG_FILE")
        if config_file:
            document = _readable_toml(Path(config_file)) or {}
            self.settings(document, f"UV_CONFIG_FILE ({config_file})")
            self.cache(document, f"UV_CONFIG_FILE ({config_file})")
            if _within(os.path.realpath(config_file), self.root):
                name = os.path.relpath(os.path.realpath(config_file), self.root)
                read = self.read(name)
                if read is not None:
                    self.found.watched[name] = read
            return
        if _is_set("UV_NO_CONFIG"):
            return
        home = os.environ.get("XDG_CONFIG_HOME", "")
        folders = [home if os.path.isabs(home) else os.path.expanduser("~/.config")]
        taken = None
        if not _is_set("UV_NO_SYSTEM_CONFIG"):
            system = (os.environ.get("XDG_CONFIG_DIRS") or "/etc/xdg").split(os.pathsep)
            folders += [*filter(None, system), "/etc"]
            # The one system file uv reads: the first there is, in the folders
            # up to an empty entry, and then in /etc.
            searched = (*takewhile(bool, system), "/etc")
            taken = next((path for path in (Path(folder) / "uv" / SETTINGS_FILE
                                            for folder in searched) if os.path.isfile(path)), None)
        # What names a place is looked for in every file, and one uv passes over
        # is refused all the same: the smaller error. What decides the cache is
        # taken only from the files uv reads.
        for position, folder in enumerate(folders):
            path = Path(folder) / "uv" / SETTINGS_FILE
            document = _readable_toml(path) or {}
            self.settings(document, str(path))
            if position == 0 or path == taken:
                self.cache(document, str(path))

    def above(self, document: dict | None, own_settings: bool) -> None:
        """Refuse what uv reads above the repository and the copy cannot hold."""
        parents = list(Path(self.root).parents)
        if document is None:
            for parent in parents:
                if (parent / PROJECT_FILE).is_file():
                    self.refuse(f"There is no {PROJECT_FILE} here, so uv would take "
                                f"{parent} as the workspace root.")
            return
        if "workspace" not in _table(_table(document, "tool"), "uv"):
            self.workspace_above(parents)
        if (own_settings or os.environ.get("UV_CONFIG_FILE") or _is_set("UV_NO_CONFIG")):
            return
        for parent in parents:
            found = None
            if os.path.lexists(parent / SETTINGS_FILE):
                found = parent / SETTINGS_FILE
            elif "uv" in _table(_readable_toml(parent / PROJECT_FILE), "tool"):
                found = parent / PROJECT_FILE
            if found is not None:
                self.refuse(f"uv would read its settings from {found}, above the repository, "
                            f"which the private copy does not hold. A [tool.uv] table in "
                            f"this project's {PROJECT_FILE}, even an empty one, stops uv "
                            f"from reading it.")

    def workspace_above(self, parents: list[Path]) -> None:
        # The nearest project file above decides, whatever it holds.
        for parent in parents:
            if not (parent / PROJECT_FILE).is_file():
                continue
            settings = _table(_table(_readable_toml(parent / PROJECT_FILE), "tool"), "uv")
            workspace = _table(settings, "workspace")

            def patterns(key: str) -> list[str]:
                # As uv does: each joined to the folder that declares it, which
                # leaves an absolute one as it is.
                return [os.path.join(glob.escape(str(parent)), os.path.normpath(pattern))
                        for pattern in _strings(workspace.get(key))]

            listed = any(PurePosixPath(self.root).full_match(item) for item in patterns("members"))
            excluded = any(fnmatchcase(self.root, item) for item in patterns("exclude"))
            if listed and not excluded:
                self.refuse(f"uv would take {parent}, above the repository, as the workspace "
                            f"root: its {PROJECT_FILE} lists this folder as a member, and uv "
                            f"would lock there.")
            return

    def survey(self, ask_uv: bool) -> Survey:
        self.environment()
        self.copy(LOCK_NAME)
        for name in ROOT_FILES:
            self.copy(name)
        project = self.copy(PROJECT_FILE)
        document = None if project is None else self.toml(project, PROJECT_FILE)
        own = SETTINGS_FILE in self.found.files or "uv" in _table(document, "tool")
        self.above(document, own)
        settings = self.found.files.get(SETTINGS_FILE)
        if settings is not None:
            try:
                table = tomllib.loads(settings[0].decode("utf-8"))
            except (ValueError, RecursionError):
                table = {}  # it names nothing to copy, and uv fails on it
            self.settings(table, SETTINGS_FILE)
        # uv takes `dependency-metadata` from one place: a `uv.toml` here hides
        # the `[tool.uv]` of the project file, and UV_CONFIG_FILE hides both.
        if os.environ.get("UV_CONFIG_FILE"):
            table = _readable_toml(Path(os.environ["UV_CONFIG_FILE"])) or {}
        elif _is_set("UV_NO_CONFIG"):
            table = {}
        elif settings is None:
            table = _table(_table(document, "tool"), "uv")
        if not os.environ.get("UV_CONFIG_FILE"):  # that one is read below
            self.cache(table, SETTINGS_FILE if settings is not None else PROJECT_FILE)
        self.metadata = _tables(table.get("dependency-metadata"))
        self.user_settings()
        self.cache_outside()
        self.queue.append((".", "root", ""))
        self.follow()
        self.holds_no_stray_file()
        if ask_uv:
            self.workspaces(document)
        return self.found


_STATE_IT = ("State its name, version and dependencies in [[tool.uv.dependency-metadata]], "
             "or make the metadata static.")


def survey(root: Path, ask_uv: bool = True) -> Survey:
    """Everything the copy will hold, or Refused.

    Without `ask_uv` only files are read, and uv is not started.
    """
    try:
        return _Walk(root).survey(ask_uv)
    except (OSError, ValueError, RecursionError) as exc:
        # Such as a path with a null byte in it: what uv would read is unknown.
        raise Refused(f"What uv needs could not be read ({exc}).") from None


def changes(before: Survey, ask_uv: bool = True) -> list[str]:
    """What in the repository differs from what was copied, each named."""
    try:
        after = survey(Path(before.root), ask_uv)
    except Refused as refused:
        return [str(refused)]
    old, new = before.state(), after.state()
    return sorted(name for name in old.keys() | new.keys() if old.get(name) != new.get(name))


def last_look(before: Survey) -> list[str]:
    """`changes` with nothing slow in it, for the instant before the rename.

    uv.lock is read once more at the end: the rename would destroy an edit to it,
    where an edit to another file is only left unresolved.
    """
    changed = changes(before, ask_uv=False)
    if changed:
        return changed
    try:
        now = _Walk(Path(before.root)).read(LOCK_NAME)
    except Refused as refused:
        return [str(refused)]
    return [] if now == before.files[LOCK_NAME] else [LOCK_NAME]


# --- what uv says --------------------------------------------------------------------

def _uv_says(*argv: str, env: dict[str, str] | None = None,
             cwd: str | None = None) -> str | None:
    """What one uv query prints, or None when it fails, as an older uv does."""
    # --color: FORCE_COLOR and CLICOLOR_FORCE colour what uv prints into a pipe too.
    done = subprocess.run(["uv", "--color", "never", *argv], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=env, cwd=cwd)
    # Only the newline that ends it: a folder's name may end in a space.
    said = done.stdout.decode(errors="replace").removesuffix("\n")
    return said if done.returncode == 0 and said else None


# --- the copy ----------------------------------------------------------------------

@dataclass(frozen=True)
class Copy:
    """The private copy, for tools that are started in the repository."""

    #: The repository's root.
    root: str
    #: The copy's.
    project: Path
    #: The environment of uv, and of uv alone, when it works on the copy.
    env: dict[str, str]

    @property
    def lock(self) -> Path:
        return self.project / LOCK_NAME

    def uv(self, *argv: str) -> list[str]:
        """A uv command on the copy. Without `--project` it would be on the repository."""
        return ["uv", "--project", str(self.project), *argv]


def _environment_for(root: str, project: Path) -> dict[str, str]:
    """The environment of a uv that works on the copy from the repository.

    The Python decides the candidate when there is no `requires-python`, and uv
    looks first in the project's environment, which the copy does not have. So
    it is pointed at the repository's. `uv lock` reads that environment and never
    writes to it. `${PROJECT_ROOT}` in a reference has to mean the copy.
    """
    env = _without_redirection()
    env["UV_PROJECT_ENVIRONMENT"] = os.path.join(
        root, os.environ.get("UV_PROJECT_ENVIRONMENT") or ".venv")
    env["PROJECT_ROOT"] = str(project)
    return env


@contextmanager
def private_copy(found: Survey) -> Iterator[Copy]:
    """A private copy of what `found` holds, removed afterwards.

    The folder is this user's alone and new to each run. Above the copy stand
    an empty `uv.toml` and `pyproject.toml`, which stop uv from reading the
    settings or a workspace of anything further up.
    """
    with tempfile.TemporaryDirectory(prefix="supply-chain-guards-copy-",
                                     ignore_cleanup_errors=True) as private:
        project = Path(private).resolve() / "project"
        for barrier in (SETTINGS_FILE, PROJECT_FILE):
            _write_new(project.parent / barrier, b"")
        try:
            found.write(project)
        except OSError as exc:
            raise Unsound(f"The private copy could not be written ({exc.strerror or exc}), "
                          f"so nothing was resolved.") from None
        yield Copy(found.root, project, _environment_for(found.root, project))


def _local_paths(node: object) -> Iterator[str]:
    """Every value in a lock that names a place on this machine."""
    if isinstance(node, list):
        for item in node:
            yield from _local_paths(item)
    elif isinstance(node, dict):
        for key, value in node.items():
            if key in ("path", "directory", "editable", "virtual") and isinstance(value, str):
                yield value
            elif (key == "registry" and isinstance(value, str)
                    and not value.lower().startswith(_REMOTE)):
                yield value
            else:
                yield from _local_paths(value)
    elif isinstance(node, str) and node.lower().startswith(("file:", "git+file:")):
        yield node


def candidate(copy: Copy, members: frozenset[str] | None) -> bytes:
    """The bytes of the lock uv has just left in the copy, or Unsound.

    uv does not rewrite a lock that comes out unchanged, so what shows that the
    copy's lock is the candidate is that uv took the copy as the workspace
    root: no lock above it, and, where uv can say, no other root.
    """
    project, lock = copy.project, copy.lock
    if lock.is_symlink() or not lock.is_file():
        raise Unsound(f"The private copy has no {LOCK_NAME} of its own.")
    if os.path.lexists(project.parent / LOCK_NAME):
        raise Unsound(f"uv wrote a {LOCK_NAME} above the private copy, so the one in it is "
                      f"not the candidate.")
    # With no project file uv would lock the barrier above, which is caught by
    # the check before this one, and no path could lead into a project.
    has_project = (project / PROJECT_FILE).is_file()
    if has_project:
        root = _uv_in(copy.root, str(project), "workspace", "dir", env=copy.env)
        if root is not None and root != _as_uv_prints(os.path.realpath(project)):
            raise Unsound(f"uv took {root} as the workspace root, not the private copy, so "
                          f"the {LOCK_NAME} in it is not the candidate.")
    if members is not None and _workspace_members(copy.root, str(project), copy.env) != members:
        raise Unsound("uv finds other workspace members in the private copy than in the "
                      "repository.")
    content = lock.read_bytes()
    try:
        paths = list(_local_paths(tomllib.loads(content.decode("utf-8"))))
    except (ValueError, RecursionError) as exc:
        raise Unsound(f"The candidate {LOCK_NAME} cannot be read ({exc}).") from None
    real = os.path.realpath(project)
    for path in paths:
        full = os.path.join(real, path)
        if (os.path.isabs(path) or os.path.normpath(path).split(os.sep)[0] == ".."
                or (has_project and not os.path.exists(full))
                or not _within(os.path.realpath(full), real)):
            raise Unsound(f"The candidate {LOCK_NAME} names {path}, which is not a relative "
                          f"path to something in the project.")
    return content


# --- adoption ------------------------------------------------------------------------

def leftovers(root: Path) -> list[str]:
    """The files a run that was killed while replacing uv.lock left behind."""
    return sorted(path.name for path in root.glob(f"{SHORT_LIVED}*"))


def adopt(lock: Path, content: bytes, changed_since: Callable[[], list[str]]) -> list[str]:
    """Replace `lock` with `content` in one step, keeping its permissions.

    A reader sees the old file or the new one. The content goes to a file beside
    it, on the same filesystem, created under a name nobody can foresee and
    never through anything already there, and that file is renamed over the
    lock. `changed_since` is asked between the writing and the renaming: if it
    names anything, the lock stays and the names are returned. Raises OSError
    with the lock unchanged. Unless it renamed it, this call removes the file it
    created, if it can.
    """
    short_lived = lock.with_name(f"{SHORT_LIVED}{secrets.token_hex(8)}")
    created = renamed = False
    try:
        descriptor = os.open(short_lived, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            changed = changed_since()
            if not changed:
                # Read after the look, which names a lock that is gone.
                os.fchmod(handle.fileno(), stat.S_IMODE(os.stat(lock).st_mode))
        if not changed:
            os.replace(short_lived, lock)
            renamed = True
        return changed
    finally:
        if created and not renamed:
            with suppress(OSError):
                short_lived.unlink()
