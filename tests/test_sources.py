"""What each requirements line is, and the identity it is known by.

The rule under test: every line is a registry pin, a git source, a source that
cannot be read, or the repository's own code. Nothing is dropped, and no
identity carries a user, a password, a token or a query.

The lock entries and export lines are what uv 0.12.5 wrote.
"""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import PurePosixPath

import pytest

from conftest import pypi_wheels, within
from supply_chain_guards import guarddog_cached as gc
from supply_chain_guards import sources

SHA = "cbf6598e5cbce3ba9097023c5bf783001ebbcbcb"
OTHER = "93f5930e668c0d1ddf4597e38dd0dea4e2665e7a"
HASH = "3f8804571ebe159c380ac6de37643bb4685970655d3bba243530d6558b799aa0"
ARCHIVE = "files.pythonhosted.org/packages/bd/11/293d/PySocks-1.7.1.tar.gz"


def package(name: str, source: str, *more: str) -> str:
    return "\n".join(["[[package]]", f'name = "{name}"', 'version = "1.0"',
                      f"source = {source}", *more, ""])


def lock_text(*packages: str, members: tuple[str, ...] = ()) -> str:
    manifest = ""
    if members:
        manifest = "[manifest]\nmembers = [" + ", ".join(f'"{m}"' for m in members) + "]\n\n"
    return "version = 1\n\n" + manifest + "\n".join(packages)


@pytest.fixture
def parse(tmp_path):
    """Parse these lines as a requirements file, beside a lock if one is given."""
    def run(*lines: str, lock: str | None = None):
        requirements = tmp_path / "requirements.txt"
        requirements.write_text("".join(f"{line}\n" for line in lines))
        path = None
        if lock is not None:
            path = tmp_path / "uv.lock"
            path.write_text(lock)
        return gc.parse_requirements(requirements, path)
    return run


def seen(found) -> list[tuple[str, str | None]]:
    return [(s.key, s.problem and s.problem[0]) for s in found]


# --- git: the lock and the export write one source differently -----------------

@pytest.mark.parametrize("name, locked, exported, key", [
    pytest.param(
        "hatchling",
        f"https://github.com/pypa/hatch?subdirectory=backend&tag=hatchling-v1.27.0#{SHA}",
        f"git+https://github.com/pypa/hatch@{SHA}#subdirectory=backend",
        f"hatchling @ git+https://github.com/pypa/hatch@{SHA}#subdirectory=backend",
        id="tag-and-subdirectory"),
    pytest.param(
        "iniconfig",
        f"https://github.com/pytest-dev/iniconfig?rev=v2.0.0#{SHA}",
        f"git+https://github.com/pytest-dev/iniconfig@{SHA}",
        f"iniconfig @ git+https://github.com/pytest-dev/iniconfig@{SHA}",
        id="rev"),
    pytest.param(
        "pluggy",
        f"https://github.com/pytest-dev/pluggy?branch=main#{SHA}",
        f"git+https://github.com/pytest-dev/pluggy@{SHA}",
        f"pluggy @ git+https://github.com/pytest-dev/pluggy@{SHA}",
        id="branch"),
    pytest.param(
        "sshpkg",
        f"ssh://git@example.test/org/sshpkg.git?tag=v1.0#{SHA}",
        f"git+ssh://git@example.test/org/sshpkg.git@{SHA}",
        f"sshpkg @ git+ssh://example.test/org/sshpkg.git@{SHA}",
        id="ssh"),
    pytest.param(
        "nested",
        f"ssh://git@Example.TEST:2222/org/n.git?subdirectory=a+b%2Fc&rev=main#{SHA}",
        f"git+ssh://git@Example.TEST:2222/org/n.git@{SHA}#subdirectory=a%20b/c",
        f"nested @ git+ssh://example.test:2222/org/n.git@{SHA}#subdirectory=a b/c",
        id="port-host-case-and-encoded-subdirectory"),
])
def test_the_lock_and_the_export_give_a_git_source_one_key(parse, name, locked, exported, key):
    lock = lock_text(package(name, f'{{ git = "{locked}" }}'))
    [source] = parse(f"{name} @ {exported}", lock=lock)
    assert (source.key, source.problem) == (key, None)
    assert key in sources.baseline(tomllib.loads(lock)).keys
    # The export alone is enough to know a git source.
    assert [s.key for s in parse(f"{name} @ {exported}")] == [key]


def test_a_git_name_is_canonical_and_a_marker_is_not_part_of_the_key(parse):
    [source] = parse(f"Some_Pkg.name @ git+https://GitHub.com/o/r@{SHA.upper()} "
                     f"; sys_platform == 'linux'  # trailing comment")
    assert source.key == f"some-pkg-name @ git+https://github.com/o/r@{SHA}"


@pytest.mark.parametrize("one, other", [
    (f"git+https://h/r@{SHA}", f"git+https://h/r@{OTHER}"),
    (f"git+https://h/r@{SHA}", f"git+https://h/r@{SHA}#subdirectory=a"),
    (f"git+https://h/r@{SHA}#subdirectory=a", f"git+https://h/r@{SHA}#subdirectory=b"),
    (f"git+https://h/r@{SHA}", f"git+https://h/r2@{SHA}"),
])
def test_another_commit_or_subdirectory_is_another_source(parse, one, other):
    first, second = parse(f"p @ {one}", f"p @ {other}")
    assert first.key != second.key


def test_the_user_of_an_ssh_url_is_kept_for_the_fetch_alone(parse):
    [source] = parse(f"p @ git+ssh://deploy:hunter2@h/r@{SHA}")
    assert source.key == f"p @ git+ssh://h/r@{SHA}"
    assert source.git.url == "ssh://deploy@h/r"


def test_an_https_url_is_fetched_without_its_user_and_query(parse):
    [source] = parse(f"p @ git+https://user:tok!3n@h/r?key=s3cret@{SHA}")
    assert source.key == f"p @ git+https://h/r@{SHA}"
    assert source.git.url == "https://h/r"


# --- what cannot be fetched -------------------------------------------------------

@pytest.mark.parametrize("line", [
    f"p @ git+file:///srv/repo@{SHA}",
    f"p @ git+http://h/r@{SHA}",
    f"p @ git+ext::sh@{SHA}",
    f"p @ git+git://h/r@{SHA}",
    f"p @ git+-oProxyCommand=x@{SHA}",
    f"p @ git+ssh://-oProxyCommand=x/r@{SHA}",
    f"p @ git+ssh://-oProxyCommand=x@h/r@{SHA}",
    f"p @ git+https:///r@{SHA}",
    f"p @ git+https://h:port/r@{SHA}",
    "p @ git+https://h/r@-uupload-pack",
    "p @ git+https://h/r@main",
    "p @ git+https://h/r@cbf6598",
    f"p @ git+https://h/r@{SHA[:-1]}g",
    "p @ git+https://h/r",
    "p @ git+ssh://git@h/r",
])
def test_a_git_source_that_must_not_be_fetched_is_refused(parse, line):
    [source] = parse(line)
    assert source.problem[0] == "git-source-refused"
    assert source.git is None
    assert "git@" not in source.key


def test_a_url_with_a_user_and_no_commit_is_refused_for_the_commit(parse):
    """The '@' of `user@host` is not the one before a commit."""
    [source] = parse("p @ git+ssh://deploy:hunter2@h/r")
    assert source.key == "p @ git+ssh://h/r"
    assert source.problem == ("git-source-refused",
                              "not fetched: it is not locked to a full 40-character commit hash")


# --- archives and paths ------------------------------------------------------------

LOCKED = lock_text(
    package("proj", '{ editable = "." }'),
    package("mem", '{ editable = "members/mem" }'),
    package("spaced", '{ editable = "members/a b#+%é" }'),
    package("pathdep", '{ directory = "pathdep" }'),
    package("hashdir", '{ directory = "path dir#x" }'),
    package("eddep", '{ editable = "../eddep" }'),
    package("absdep", '{ directory = "/srv/abs dep" }'),
    package("whldep", '{ path = "dist/whldep-1.0-py3-none-any.whl" }',
            f'wheels = [{{ filename = "whldep-1.0-py3-none-any.whl", hash = "sha256:{HASH}" }}]'),
    package("pysocks", f'{{ url = "https://user:pw!9@{ARCHIVE}?token=s3cr3t" }}',
            f'sdist = {{ hash = "sha256:{HASH}" }}'),
    package("nohash", '{ url = "https://h/nohash.tar.gz" }'),
    package("nopath", '{ path = "dist/nopath.tar.gz" }'),
    package("twohash", '{ url = "https://h/twohash.tar.gz" }',
            'sdist = { hash = "sha256:1" }', 'wheels = [{ hash = "sha256:2" }]'),
    "\n".join(["[[package]]", 'name = "idna"', 'version = "3.22"',
               'source = { registry = "https://pypi.org/simple" }',
               pypi_wheels("idna", "3.22"), ""]),
    members=("mem", "proj", "spaced"),
)


def test_every_export_line_is_accounted_for(parse):
    found = parse(
        "# This file was autogenerated by uv",
        "-e .",
        "    # via proj",
        "",
        "-e ./members/mem",
        "-e ./members/a b#+%é",
        "./pathdep",
        "./path dir#x ; sys_platform == 'linux'",
        "-e ../eddep",
        "file:///srv/abs%20dep",
        "./dist/whldep-1.0-py3-none-any.whl",
        f"pysocks @ https://user:pw!9@{ARCHIVE}?token=s3cr3t",
        "    --hash=sha256:abc",
        "nohash @ https://h/nohash.tar.gz",
        "./dist/nopath.tar.gz",
        "idna==3.22",
        lock=LOCKED,
    )
    assert seen(found) == [
        ("pathdep @ path:pathdep", "source-unreadable"),
        ("hashdir @ path:path dir#x", "source-unreadable"),
        ("eddep @ path:../eddep", "source-unreadable"),
        ("absdep @ path:/srv/abs dep", "source-unreadable"),
        (f"whldep @ path:dist/whldep-1.0-py3-none-any.whl#sha256={HASH}", "source-unreadable"),
        (f"pysocks @ https://{ARCHIVE}#sha256={HASH}", "source-unreadable"),
        ("nohash @ https://h/nohash.tar.gz", "source-unidentified"),
        ("nopath @ path:dist/nopath.tar.gz", "source-unidentified"),
        ("idna==3.22", None),
    ]
    covered = sources.baseline(tomllib.loads(LOCKED)).keys
    assert {s.key for s in found if s.problem and s.problem[0] == "source-unreadable"} <= covered


def test_only_a_directory_is_waived_by_its_path_alone(parse):
    found = parse("./pathdep", "./dist/whldep-1.0-py3-none-any.whl", lock=LOCKED)
    assert [s.path_only for s in found] == [True, False]


def test_without_a_lock_no_local_line_is_quiet(parse):
    assert seen(parse("-e .", "-e ./members/mem", "./pathdep", "../x.whl", "/srv/x")) == [
        ("-e .", "source-unidentified"),
        ("-e ./members/mem", "source-unidentified"),
        ("./pathdep", "source-unidentified"),
        ("../x.whl", "source-unidentified"),
        ("/srv/x", "source-unidentified"),
    ]


def test_without_a_lock_a_url_archive_has_no_exact_identity(parse):
    assert seen(parse(f"pysocks @ https://user:pw!9@{ARCHIVE}?token=s3cr3t")) == [
        (f"pysocks @ https://{ARCHIVE}", "source-unidentified")]


@pytest.mark.parametrize("path, members", [
    ("../eddep", ("eddep",)),  # claims to be a member
    ("..", ()),                # a parent of the repository
])
def test_a_package_outside_the_repository_is_never_its_own(parse, path, members):
    lock = lock_text(package("eddep", f'{{ editable = "{path}" }}'), members=members)
    [source] = parse(f"-e {path}", lock=lock)
    assert source.problem[0] == "source-unreadable"


def test_a_member_that_links_out_of_the_repository_is_not_quiet(tmp_path, parse):
    (tmp_path / "members").mkdir()
    (tmp_path / "members" / "out").symlink_to(tmp_path.parent)
    lock = lock_text(package("out", '{ editable = "members/out" }'), members=("out",))
    [source] = parse("-e ./members/out", lock=lock)
    assert source.key == "out @ path:members/out"


def test_a_directory_in_the_repository_that_is_no_member_is_not_quiet(parse):
    lock = lock_text(package("sub", '{ editable = "sub" }'), members=("other",))
    assert [s.key for s in parse("-e ./sub", lock=lock)] == ["sub @ path:sub"]


@pytest.mark.parametrize("line", ["-e # nothing named", "--editable=", "file://["])
def test_a_line_that_names_no_path_is_not_taken_for_the_project(parse, line):
    """An empty path normalises to `.`, which is where the project is."""
    lock = lock_text(package("proj", '{ editable = "." }'))
    assert [s.problem[0] for s in parse(line, lock=lock)] == ["source-unidentified"]


def test_an_archive_with_two_hashes_has_no_exact_identity(parse):
    assert seen(parse("twohash @ https://h/twohash.tar.gz", lock=LOCKED)) == [
        ("twohash @ https://h/twohash.tar.gz", "source-unidentified")]


def test_a_hash_in_a_members_path_is_not_a_comment(parse):
    lock = lock_text(package("odd", '{ editable = "members/a #b" }'), members=("odd",))
    assert parse("-e ./members/a #b", lock=lock) == []


# --- a line is not the project because it ends up there -------------------------------

#: A lock whose root is the project, with a directory that is not a member.
ROOTED = lock_text(package("proj", '{ editable = "." }'),
                   package("vend", '{ directory = "vendor/vend" }'))


@pytest.mark.parametrize("line, found", [
    # uv writes these as they are: `..` in a query or a fragment is part of a URL.
    ("evil @ http://h/e-1.0-py3-none-any.whl?a=/../../..",
     ("evil @ http://h/e-1.0-py3-none-any.whl", "source-unidentified")),
    ("evil @ https://h/e.tar.gz?a=/../../../vendor/vend",
     ("evil @ https://h/e.tar.gz", "source-unidentified")),
    (f"evil @ git+https://h/r@{SHA}#subdirectory=x/../../..",
     (f"evil @ git+https://h/r@{SHA}#subdirectory=x/../../..", None)),
    ("junk not a requirement/..", ("junk not a requirement/..", "line-not-understood")),
    ("evil>=1/..", ("evil>=1/..", "line-not-understood")),
])
def test_only_a_path_line_is_looked_up_as_a_path(parse, line, found):
    assert seen(parse(line, lock=ROOTED)) == [found]


def test_a_member_whose_path_reads_like_a_url_line_does_not_quiet_one(parse):
    lock = lock_text(package("odd", '{ editable = "evil @ https:/h/e.tar.gz" }'),
                     members=("odd",))
    assert seen(parse("evil @ https://h/e.tar.gz", lock=lock)) == [
        ("evil @ https://h/e.tar.gz", "source-unidentified")]


@pytest.mark.parametrize("claim", [(), ("evil",)])
def test_dot_dot_after_a_link_is_not_the_project(tmp_path, parse, claim):
    """`link/..` is the parent of where the link leads, not of where it stands."""
    (tmp_path / "link").symlink_to(tmp_path.parent)
    lock = lock_text(package("proj", '{ editable = "." }'),
                     package("evil", '{ directory = "link/.." }'), members=claim)
    assert seen(parse("./link/..", lock=lock)) == [("evil @ path:link/..", "source-unreadable")]


@pytest.mark.parametrize("line", ["--hash=sha256:abc evil==1.0", "--hashes /srv/x"])
def test_only_a_hash_and_nothing_more_is_a_continuation(parse, line):
    assert [s.problem[0] for s in parse(line)] == ["line-not-understood"]


# --- anything else -------------------------------------------------------------

@pytest.mark.parametrize("line", [
    "unpinned>=1.0", "-r other.txt", "--index-url https://example.org",
    "git+https://h/r@" + SHA, "https://h/x.tar.gz", "p @ ssh://h/r",
    "p @ git+ext::sh -c id", "a==1.0 and-more",
])
def test_a_line_that_is_not_understood_is_kept(parse, line):
    [source] = parse(line)
    assert source.problem[0] == "line-not-understood"


@pytest.mark.parametrize("line", [
    "--index-url https://tok!3n:pw!9@h/simple?key=s3cr3t",
    "git+https://tok!3n:pw!9@h/r?key=s3cr3t@" + SHA,
    "p @ git+ext::sh https://tok!3n@h/r?key=s3cr3t",
    "nonsense tok!3n@h:org/repo pw!9 https://u:pw!9@h/?s3cr3t",
    "--index-url https://tok!3n@host",
])
def test_a_line_that_is_not_understood_is_named_without_its_secrets(parse, line):
    [source] = parse(line)
    for secret in ("tok!3n", ":pw!9@", "s3cr3t"):
        assert secret not in source.key and secret not in source.problem[1]


def test_scrub_takes_out_what_it_is_told_is_secret():
    assert sources.scrub("no such user tok!3n\x1b[31m", ("tok!3n",)) == "no such user ***?[31m"


# --- a path the export cannot carry ---------------------------------------------

def locked_path(path: str, name: str = "evil", members: tuple[str, ...] = ()) -> str:
    """A lock with the project, a member `mem`, and `name` in the directory `path`."""
    # A TOML basic string takes JSON's escapes, but must have DEL escaped too.
    written = json.dumps(path).replace("\x7f", "\\u007f")
    return lock_text(package("proj", '{ editable = "." }'), package("mem", '{ editable = "mem" }'),
                     package(name, f"{{ directory = {written} }}"),
                     members=("mem", "proj", *members))


def exported(path: str, marker: str) -> str:
    """What uv 0.12.5 writes for a relative path: as it is, but for the controls it drops."""
    written = re.sub("\x1b\\[[0-9;]*m|[\x00-\x08\x0b\x0e-\x1f]", "", path)
    return f"./{written}{marker}"


UNCARRIED = [
    ". ; d", "mem ; d", "mem ;", ".\n# d", "mem\r# d", ".\f# d", ".\u2028# d", "mem ", "mem\\",
    "mem\xa0", "mem\x1b[0m", "mem\x00", "mem\x0b", "mem\t",
]


@pytest.mark.parametrize("marker", ["", " ; sys_platform == 'linux'"])
@pytest.mark.parametrize("path", UNCARRIED)
def test_a_path_the_export_cannot_carry_is_reported_from_the_lock(parse, path, marker):
    """Its own line can read as the project's or a member's, and be left out."""
    found = parse(*exported(path, marker).split("\n"), lock=locked_path(path))
    assert ("evil @ path:" + sources.printable(str(PurePosixPath(path))),
            "source-unidentified") in seen(found)


def test_a_members_path_cannot_stand_for_another_line(parse):
    """A member named after what the export writes for another dependency."""
    lock = lock_text(package("odd", '{ editable = "vend ; sys_platform == \'linux\'" }'),
                     package("vend", '{ directory = "vend" }'), members=("odd",))
    found = parse("./vend ; sys_platform == 'linux'", lock=lock)
    assert seen(found) == [
        ("vend @ path:vend", "source-unreadable"),
        ("odd @ path:vend ; sys_platform == 'linux'", "source-unidentified")]


def test_no_character_in_a_folders_name_lets_it_go_unreported(tmp_path):
    """Every character up to the last space there is, in a name and at its end.

    A path is either reported from the lock, or its own line reads back as it.
    """
    lost = []
    # A printable character past ASCII means nothing to the parser.
    characters = [c for c in map(chr, range(0x3100))
                  if c < "\x80" or c.isspace() or not c.isprintable()]
    for character in characters:
        for path in (f"mem{character}", f"mem{character}# d", f".{character}; d"):
            path = str(PurePosixPath(path))
            if not sources._export_carries(path):
                continue
            lock = sources._Lock({"package": [
                {"name": "proj", "source": {"editable": "."}},
                {"name": "evil", "source": {"directory": path}}]}, tmp_path)
            for marker in ("", " ; m"):
                read = exported(path, marker).splitlines()
                found = sources._classify(read[0], lock) if len(read) == 1 else None
                if found is None or found.key != f"evil @ path:{path}":
                    lost.append((path, marker))
    assert lost == []


@pytest.mark.parametrize("path", ["a;b", "a#b", "a #b", "a ;b", "a%20b", "a\\b", "é ? 'q'"])
def test_a_path_the_export_carries_is_read_from_its_line(parse, path):
    for marker in ("", " ; sys_platform == 'linux'"):
        found = parse(exported(path, marker), lock=locked_path(path))
        assert seen(found) == [(f"evil @ path:{path}", "source-unreadable")]


@pytest.mark.parametrize("line, path", [
    ("..", ".."), ("../..", "../.."), ("-e ..", ".."), (".. ; sys_platform == 'linux'", ".."),
])
def test_a_parent_directory_is_a_path(parse, line, path):
    """uv writes it with no slash after it."""
    lock = lock_text(package("outer", f'{{ directory = "{path}" }}'))
    assert seen(parse(line, lock=lock)) == [(f"outer @ path:{path}", "source-unreadable")]


@pytest.mark.parametrize("source, more", [
    ('{ path = "members/mem.whl" }', 'wheels = [{ hash = "sha256:1" }]'),
    ('{ path = "." }', 'sdist = { hash = "sha256:1" }'),
])
def test_an_archive_is_never_its_own_code_whatever_it_is_called(parse, source, more):
    lock = lock_text(package("mem", source, more), members=("mem",))
    path = "members/mem.whl" if "whl" in source else "."
    assert seen(parse(f"./{path}" if path != "." else ".", lock=lock)) == [
        (f"mem @ path:{path}#sha256=1", "source-unreadable")]
    assert f"mem @ path:{path}#sha256=1" in sources.baseline(tomllib.loads(lock)).keys


@pytest.mark.parametrize("source, more", [
    ('{ directory = "d\\u001b[2K" }', ""),
    ('{ path = "d\\u001b[2K.whl" }', 'wheels = [{ hash = "sha256:1\\u001b" }]'),
    ('{ url = "https://h/\\u001b[2K" }', ""),
])
def test_nothing_in_a_key_is_acted_on_by_a_terminal(parse, source, more):
    lock = lock_text(package("odd\\u001b", source, more))
    keys = sources.baseline(tomllib.loads(lock)).keys
    found = parse("odd @ https://h/\x1b[2K", lock=lock)
    assert all(key.isprintable() for key in [*keys, *(s.key for s in found)])


# --- what a base lock pins -------------------------------------------------------

@pytest.mark.parametrize("name, source, members", [
    ("proj", '{ editable = "." }', ()),
    ("mem", '{ editable = "mem" }', ("mem",)),
    # Claimed, so never judged, wherever it lies.
    ("out", '{ editable = "../out" }', ("out",)),
    ("virt", '{ virtual = "virt" }', ()),
    ("odd", '{ directory = "vend\\u001b" }', ()),
])
def test_what_was_never_judged_is_not_pinned(name, source, members):
    lock = lock_text(package(name, source), members=members)
    assert sources.baseline(tomllib.loads(lock)).keys == frozenset()


# --- hostile lengths, and what scrubbing keeps -----------------------------------

@pytest.mark.parametrize("line", [
    pytest.param("a" + " " * 400_000 + "x", id="spaces-after-a-name"),
    pytest.param("a[" * 200_000, id="brackets"),
    pytest.param("a==1" + " " * 400_000 + "x", id="spaces-after-a-pin"),
    pytest.param("a==1;" + " --hash=x" * 45_000 + " y", id="hashes-after-a-marker"),
    # A marker may hold a newline, so a lock can write a line that starts so.
    pytest.param("--hash=" * 60 + "x y", id="hashes-run-together"),
    pytest.param("a" * 400_000, id="long-word"),
    pytest.param("://" * 130_000, id="schemes"),
    pytest.param("a:" * 200_000, id="colons"),
    pytest.param("a @ git+https://h/" + "a" * 400_000, id="git-url"),
])
def test_no_line_costs_more_than_its_length(parse, line):
    with within(10):
        parse(line)


@pytest.mark.parametrize("text, shown", [
    ("--index-url=tok!3n@host:80/s", "--index-url=host:80/s"),
    ("--token=u:pw@host/s", "--token=host/s"),
    ("u:pw=9@host:path", "host:path"),
    ("see deploy@h/r and a@b@host/r", "see h/r and a@host/r"),
    ("https://h/r?a=1#f?b=2 http://x://y?c=3", "https://h/r#f?b=2 http://x://y"),
    ("https://h/go?u=http://x?t=4", "https://h/go"),
])
def test_scrubbing_keeps_what_is_not_secret(text, shown):
    assert sources.scrub(text) == shown
