"""Whose release a registry pin is: `uv.lock` decides, not the export.

The rule under test: a pin is scanned as PyPI's release only when its entry in
`uv.lock` takes it from PyPI and every file it lists is one PyPI hosts for that
release. GuardDog reads PyPI whatever the lock names, so anything else is
INCOMPLETE, and only one case of it can be waived.
"""
from __future__ import annotations

import hashlib
import json
import re
import tomllib

import pytest
from packaging.version import Version

from conftest import clean_report, git_in, risk
from supply_chain_guards import cli, sources
from supply_chain_guards import guarddog_cached as gc

PYPI = "https://pypi.org/simple"
OTHER = "https://other.example/simple"
HOST = "https://files.pythonhosted.org"
PACKAGES = f"{HOST}/packages/ab/cd/{'e' * 60}"
WHEEL = "demo-1.0-py3-none-any.whl"
SDIST = "demo-1.0.tar.gz"
H1, H2 = "a" * 64, "b" * 64
#: The digest of two files whose hashes are 64 times `a` and 64 times `b`.
DIGEST_OF_H1_H2 = "864f51ecf848c035c5c4549e5a7c5151e6786d7eb37a91e1cec7f674e81fa821"
SCAN, CHANGED = (), ("--changed-since", "base")
FLOWS = {"scan": SCAN, "changed": CHANGED}


def table(url: str | None = None, digest: str | None = H1, **more) -> str:
    """One file of a lock entry. `digest` is a sha256 in hex, or a whole hash."""
    fields = {} if url is None else {"url": url}
    if digest is not None:
        fields["hash"] = digest if ":" in digest else f"sha256:{digest}"
    fields.update(more)
    return "{ " + ", ".join(f"{key} = {json.dumps(value)}"
                            for key, value in fields.items()) + " }"


def pypi(filename: str = WHEEL, digest: str | None = H1) -> str:
    return table(f"{PACKAGES}/{filename}", digest)


def entry(*wheels: str, sdist: str | None = None, source: str | None = None,
          index: str = PYPI, name: str = "demo", version: str = "1.0") -> str:
    """A lock entry. `source` is the whole TOML value; by default a registry's."""
    lines = ["[[package]]", f'name = "{name}"', f'version = "{version}"']
    if source != "":
        lines.append(f"source = {source or f'{{ registry = {json.dumps(index)} }}'}")
    if sdist:
        lines.append(f"sdist = {sdist}")
    if wheels:
        lines.append(f"wheels = [{', '.join(wheels)}]")
    return "\n".join(lines) + "\n"


def lock(*entries: str, head: str = "version = 1\n") -> str:
    project = '[[package]]\nname = "proj"\nversion = "0"\nsource = { virtual = "." }\n'
    return "\n".join([head, project, *entries])


def key(*digests: str, index: str = OTHER, pin: str = "demo==1.0") -> str:
    """The waiver key of another index's release, computed as the README states it."""
    text = "".join(f"{h}\n" for h in sorted({f"sha256:{d}" for d in digests}))
    return f"{pin} @ registry+{index}#files-sha256={hashlib.sha256(text.encode()).hexdigest()}"


@pytest.fixture
def repo(tmp_path, monkeypatch, tools, guarddog):
    root = tmp_path / "repo"
    root.mkdir()
    git_in(root, "init", "-q")
    monkeypatch.chdir(root)
    guarddog.answer("demo", "1.0", clean_report("demo"))
    guarddog.answer("good", "1.0", clean_report("good"))
    return root


def commit(repo, text: str) -> None:
    (repo / "uv.lock").write_text(text)
    git_in(repo, "add", "uv.lock")
    git_in(repo, "commit", "-q", "--allow-empty", "-m", "c")


@pytest.fixture
def run(repo, tools):
    """Commit `base`, then scan `head` whose export is `lines`."""
    def scan(head: str, *flags: str, base: str | None = None, lines=("demo==1.0",)) -> int:
        commit(repo, lock() if base is None else base)
        git_in(repo, "tag", "-f", "base")
        commit(repo, head)
        tools.on("uv", "export", write_output="".join(f"{line}\n" for line in lines))
        return cli.main(["scan", *flags])
    return scan


def waive(isolated_cache, waivers: dict[str, list[str]]) -> None:
    isolated_cache.mkdir(parents=True, exist_ok=True)
    (isolated_cache / "accepted.json").write_text(json.dumps(
        {"schema": 1, "accepted": {k: {"rules": rules} for k, rules in waivers.items()}}))


def stored(isolated_cache) -> str:
    """Everything written beside the cache, names and contents."""
    return "".join(f"{p}\n{p.read_text()}" for p in isolated_cache.rglob("*") if p.is_file())


# --- the verdict table --------------------------------------------------------

#: Each row that is INCOMPLETE: its entry, the key it goes by, and whether that
#: key can be waived.
ROWS = {
    "a PyPI entry with a bad file": (
        entry(table(f"https://evil.example/{WHEEL}")),
        f"demo==1.0 @ registry+{PYPI}", False),
    "a PyPI entry with no file": (entry(), f"demo==1.0 @ registry+{PYPI}", False),
    "another index, every file hashed": (
        entry(pypi(digest=H1), index=OTHER), key(H1), True),
    "another index, a file without a hash": (
        entry(pypi(), pypi(SDIST, None), index=OTHER), f"demo==1.0 @ registry+{OTHER}", False),
    "another index, a hash that is not sha256": (
        entry(pypi(digest="sha512:" + "a" * 128), index=OTHER),
        f"demo==1.0 @ registry+{OTHER}", False),
    "another index, a hash with more after it": (
        entry(pypi(digest=f"sha256:{H1}\nsha256:{H2}"), index=OTHER),
        f"demo==1.0 @ registry+{OTHER}", False),
    "another index, no file": (entry(index=OTHER), f"demo==1.0 @ registry+{OTHER}", False),
    "another index, a file that is not a table": (
        entry('"x"', index=OTHER), f"demo==1.0 @ registry+{OTHER}", False),
    "an empty registry": (entry(pypi(), index=""), "demo==1.0 @ no registry", False),
    "a registry that is not text": (
        entry(pypi(), source="{ registry = 1 }"), "demo==1.0 @ no registry", False),
    "no source": (entry(pypi(), source=""), "demo==1.0 @ no registry", False),
    "an unknown kind": (entry(pypi(), source='{ warehouse = "w" }'),
                        "demo==1.0 @ no registry", False),
    "a source that is not a table": (entry(pypi(), source='"pypi"'),
                                     "demo==1.0 @ no registry", False),
    "two kinds": (entry(pypi(), source=f'{{ registry = "{PYPI}", virtual = "v" }}'),
                  f"demo==1.0 @ registry+{PYPI}", False),
    "an unknown kind beside a registry": (
        entry(pypi(), source=f'{{ registry = "{PYPI}", warehouse = "w" }}'),
        f"demo==1.0 @ registry+{PYPI}", False),
}


@pytest.mark.parametrize("flags", FLOWS.values(), ids=FLOWS)
def test_a_pypi_entry_whose_files_all_pass_is_judged_as_before(
        run, guarddog, isolated_cache, flags):
    guarddog.answer("demo", "1.0", clean_report("demo", risks=[risk("high")]))
    head = lock(entry(pypi(), sdist=pypi(SDIST, H2)))
    assert run(head, *flags) == 1
    assert guarddog.scans() == ["demo==1.0"]
    waive(isolated_cache, {"demo==1.0": ["threat-network-exfiltration"]})
    assert run(head, *flags) == 0


@pytest.mark.parametrize("flags", FLOWS.values(), ids=FLOWS)
@pytest.mark.parametrize("row", ROWS)
def test_each_other_entry_is_incomplete_and_never_scanned(
        run, guarddog, isolated_cache, capsys, row, flags):
    text, named, waivable = ROWS[row]
    assert run(lock(text), *flags) == 1
    out = capsys.readouterr().out
    rule = "source-unreadable" if waivable else "source-unidentified"
    assert f"INCOMPLETE {named}  ({rule})" in out
    assert ("cannot be waived" in out) is not waivable
    assert guarddog.scans() == []
    assert "demo" not in stored(isolated_cache).replace(str(isolated_cache), "")


@pytest.mark.parametrize("flags", FLOWS.values(), ids=FLOWS)
@pytest.mark.parametrize("row", ROWS)
def test_no_wrong_waiver_clears_an_entry(run, isolated_cache, row, flags):
    text, named, waivable = ROWS[row]
    every = ["source-unidentified", "source-unreadable", "guarddog-cached"]
    waivers = {name: every for name in ("demo==1.0", named.partition("#")[0], named)}
    if waivable:
        waivers[named] = ["source-unidentified", "guarddog-cached"]
    waive(isolated_cache, waivers)
    assert run(lock(text), *flags) == 1


@pytest.mark.parametrize("flags", FLOWS.values(), ids=FLOWS)
def test_another_index_is_cleared_by_its_own_key_and_rule_and_stays_named(
        run, guarddog, isolated_cache, capsys, flags):
    text, named, _ = ROWS["another index, every file hashed"]
    waive(isolated_cache, {named: ["source-unreadable"]})
    assert run(lock(text), *flags) == 0
    out = capsys.readouterr().out
    assert f"ACCEPTED without being scanned — {named}: source-unreadable" in out
    assert "clean 0 · advisory findings 0 · BLOCKED 0 · INCOMPLETE 0 · accepted unscanned 1" in out
    assert guarddog.scans() == []


# --- the two indexes ----------------------------------------------------------

@pytest.mark.parametrize("index", [PYPI, PYPI + "/"])
def test_both_spellings_of_pypi_are_pypi(run, guarddog, index):
    assert run(lock(entry(pypi(), index=index))) == 0
    assert guarddog.scans() == ["demo==1.0"]


@pytest.mark.parametrize("index", [
    "http://pypi.org/simple", "https://PyPI.org/simple", PYPI + "//",
    "https://pypi.org:443/simple", "https://pypi.org/simple?x=1", "https://pypi.org",
])
def test_any_other_spelling_is_another_index(run, guarddog, capsys, index):
    assert run(lock(entry(pypi(), index=index))) == 1
    assert "(source-unreadable)" in capsys.readouterr().out
    assert guarddog.scans() == []


# --- the file rule ------------------------------------------------------------

#: File URLs the rule refuses, each for one reason.
BAD_URLS = {
    "http": f"http://files.pythonhosted.org/packages/ab/cd/{'e' * 60}/{WHEEL}",
    "another host": f"https://evil.example/packages/ab/cd/{'e' * 60}/{WHEEL}",
    "a longer host that starts right":
        f"{HOST}.evil.example/packages/ab/cd/{'e' * 60}/{WHEEL}",
    "another spelling of the host":
        f"https://Files.PythonHosted.org/packages/ab/cd/{'e' * 60}/{WHEEL}",
    "user information":
        f"https://u@files.pythonhosted.org/packages/ab/cd/{'e' * 60}/{WHEEL}",
    "a port": f"{HOST}:443/packages/ab/cd/{'e' * 60}/{WHEEL}",
    "a query": f"{PACKAGES}/{WHEEL}?x=1",
    "a fragment": f"{PACKAGES}/{WHEEL}#x",
    "an extra segment": f"{PACKAGES}/x/{WHEEL}",
    "a segment too few": f"{HOST}/packages/ab/{'e' * 60}/{WHEEL}",
    "a way out of the path": f"{HOST}/packages/../cd/{'e' * 60}/{WHEEL}",
    "a short hash folder": f"{HOST}/packages/ab/cd/{'e' * 59}/{WHEEL}",
    "upper case in a hash folder": f"{HOST}/packages/AB/cd/{'e' * 60}/{WHEEL}",
    "no hash folders": f"{HOST}/packages/{WHEEL}",
    "a backslash": f"{PACKAGES}/x\\{WHEEL}",
    "a space": f"{PACKAGES}/{WHEEL} ",
    "a newline": f"{PACKAGES}/{WHEEL}\n",
}


@pytest.mark.parametrize("url", BAD_URLS.values(), ids=BAD_URLS)
def test_a_file_url_that_is_not_pypis_is_refused(run, guarddog, capsys, url):
    assert run(lock(entry(table(url)))) == 1
    out = capsys.readouterr().out
    assert f"demo==1.0 @ registry+{PYPI}  (source-unidentified)" in out
    assert "not a file URL of files.pythonhosted.org" in out
    assert guarddog.scans() == []


#: Wheel tables the rule refuses, and what is said of each.
BAD_WHEELS = {
    "another project": (pypi("evil-1.0-py3-none-any.whl"), "a file of another project"),
    "another version": (pypi("demo-0.9-py3-none-any.whl"), "a file of another version"),
    "a later version": (pypi("demo-1.0.post1-py3-none-any.whl"), "a file of another version"),
    "not a wheel's name": (pypi("demo-1.0.whl"), "is not that of a wheel"),
    "an sdist among the wheels": (pypi(SDIST), "is not that of a wheel"),
    "an encoded slash": (pypi("x%2F" + WHEEL), "decodes to one with"),
    "an encoded backslash": (pypi("x%5C" + WHEEL), "decodes to one with"),
    "encoded twice": (pypi("demo-1.0%252Bx-py3-none-any.whl"), "decodes to one with"),
    "an encoded space": (pypi("demo-1.0-py3-none-any%20.whl"), "decodes to one with"),
    "an encoded control": (pypi("demo-1.0-py3-none-any%07.whl"), "decodes to one with"),
    "no hash": (pypi(digest=None), "has no sha256 hash"),
    "another algorithm": (pypi(digest="sha1:" + "a" * 40), "has no sha256 hash"),
    "upper case hex": (pypi(digest="A" * 64), "has no sha256 hash"),
    "a short hash": (pypi(digest="a" * 63), "has no sha256 hash"),
    "a long hash": (pypi(digest=f"sha256:{'a' * 65}"), "has no sha256 hash"),
    "a second hash after it": (pypi(digest=f"sha256:{H1}\nsha256:{H2}"), "has no sha256 hash"),
    "a path for a url": (table(path=f"dist/{WHEEL}"), "has no URL"),
    "a filename for a url": (table(filename=WHEEL), "has no URL"),
    "a url that is not text": (table(1), "has no URL"),
    "not a table": ('"x"', "is not a table"),
}


@pytest.mark.parametrize("wheel, condition", BAD_WHEELS.values(), ids=BAD_WHEELS)
def test_one_bad_wheel_among_good_ones_is_incomplete(run, guarddog, capsys, wheel, condition):
    assert run(lock(entry(pypi(), wheel, sdist=pypi(SDIST, H2)))) == 1
    out = capsys.readouterr().out
    assert f"demo==1.0 @ registry+{PYPI}  (source-unidentified)" in out
    assert condition in out
    assert guarddog.scans() == []


@pytest.mark.parametrize("sdist, condition", [
    (pypi("evil-1.0.tar.gz"), "a file of another project"),
    (pypi("demo-extra-1.0.tar.gz"), "a file of another project"),
    (pypi("demo-0.9.tar.gz"), "a file of another version"),
    (pypi("demo-1.0.tar.bz2"), "is not that of an sdist"),
    (pypi(WHEEL), "is not that of an sdist"),
    (pypi(SDIST, None), "has no sha256 hash"),
], ids=["project", "longer name", "version", "bz2", "a wheel", "no hash"])
def test_a_bad_sdist_beside_good_wheels_is_incomplete(run, guarddog, capsys, sdist, condition):
    assert run(lock(entry(pypi(), sdist=sdist))) == 1
    assert condition in capsys.readouterr().out
    assert guarddog.scans() == []


def test_no_file_is_of_a_version_that_cannot_be_read(run, guarddog, capsys):
    assert run(lock(entry(pypi(), version="one")), lines=("demo==one",)) == 1
    assert f"{WHEEL}: it is a file of another version" in capsys.readouterr().out
    assert guarddog.scans() == []


def test_wheels_that_are_not_a_list_are_refused(run, guarddog, capsys):
    assert run(lock(entry(sdist=pypi(SDIST)) + 'wheels = "x"\n')) == 1
    assert "is not a table" in capsys.readouterr().out
    assert guarddog.scans() == []


@pytest.mark.parametrize("name, version, filename, list_", [
    ("My_Pkg", "1.0", "my.pkg-1.0-py3-none-any.whl", "wheel"),
    ("my-pkg", "1.0", "My_Pkg-1.0.tar.gz", "sdist"),
    ("my-pkg", "1.0", "my-pkg-1.0.tar.gz", "sdist"),
    ("demo", "1.0", "demo-1.0.0-py3-none-any.whl", "wheel"),
    ("demo", "1.0.0", "demo-1.0.tar.gz", "sdist"),
    ("demo", "1.0", "demo-1.0.zip", "sdist"),
    ("demo", "1.0+cpu", "demo-1.0%2Bcpu-py3-none-any.whl", "wheel"),
    ("demo", "1.0", "demo-1.0-1-py3-none-any.whl", "wheel"),
])
def test_a_file_of_the_release_is_accepted_however_it_is_spelled(
        run, guarddog, name, version, filename, list_):
    guarddog.answer(name.lower(), version, clean_report(name))
    file = pypi(filename)
    text = entry(file, name=name, version=version) if list_ == "wheel" else entry(
        sdist=file, name=name, version=version)
    assert run(lock(text), lines=(f"{name}=={version}",)) == 0
    assert guarddog.scans() == [f"{name.lower()}=={version}"]


# --- what judging may cost -----------------------------------------------------

def wheel_of(length: int) -> str:
    """A wheel's name of this release, `length` characters long."""
    head, tail = "demo-1.0-py3-none-", ".whl"
    return head + "a" * (length - len(head) - len(tail)) + tail


@pytest.mark.parametrize("filename", [
    wheel_of(255), wheel_of(255).replace("a.whl", "%61.whl"),
], ids=["as written", "longer until decoded"])
def test_a_file_name_of_255_characters_is_parsed(run, guarddog, filename):
    assert run(lock(entry(pypi(filename)))) == 0
    assert guarddog.scans() == ["demo==1.0"]


@pytest.mark.parametrize("list_, filename", [
    ("wheels", wheel_of(256)), ("sdist", f"demo-1.0{'.0' * 130}.tar.gz"),
], ids=["a wheel", "an sdist"])
def test_a_longer_file_name_is_refused_without_parsing_it(
        run, guarddog, capsys, monkeypatch, list_, filename):
    """Parsing a wheel's name costs the cube of the number of its tags."""
    for parser in ("parse_wheel_filename", "parse_sdist_filename"):
        monkeypatch.setattr(sources, parser, lambda name: pytest.fail(f"parsed {len(name)}"))
    file = pypi(filename)
    assert run(lock(entry(file) if list_ == "wheels" else entry(sdist=file))) == 1
    assert "its name is longer than 255 characters" in capsys.readouterr().out
    assert guarddog.scans() == []


def test_the_locks_version_is_read_once_however_many_files(run, monkeypatch):
    """Read for each file, it would cost its length times the number of them."""
    read = []
    monkeypatch.setattr(sources, "Version", lambda text: read.append(text) or Version(text))
    assert run(lock(entry(pypi(), pypi(), sdist=pypi(SDIST, H2)))) == 0
    assert read == ["1.0"]


# --- what is said -------------------------------------------------------------

def test_the_file_and_the_condition_are_named_and_how_to_get_out(run, capsys):
    assert run(lock(entry(pypi(), pypi("evil-1.0-py3-none-any.whl"),
                          table(f"https://evil.example/{WHEEL}"),
                          table("https://evil.example")))) == 1
    out = capsys.readouterr().out
    assert "evil-1.0-py3-none-any.whl: it is a file of another project" in out
    assert f"{WHEEL}: its URL is not a file URL of files.pythonhosted.org" in out
    assert "wheel 4: its URL is not a file URL of files.pythonhosted.org" in out
    assert "lists files that do not pass" in out and "lists no file" not in out
    assert "Find out how" in out and "uv lock --upgrade-package demo" in out
    assert "under a name this rule refuses, stays refused" in out
    assert not re.search(r"uv lock(?! --upgrade)", out) and "evil.example" not in out


def test_an_entry_with_no_file_says_so(run, capsys):
    assert run(lock(entry())) == 1
    out = capsys.readouterr().out
    assert "lists no file for it" in out and "do not pass" not in out
    assert "a marker rules out every wheel" in out and "find out how" in out
    assert "--upgrade" not in out and "lists PyPI's files" not in out


def test_another_index_with_no_file_says_so(run, capsys):
    assert run(lock(entry(index=OTHER))) == 1
    assert "lists no file, or one without a sha256" in capsys.readouterr().out


@pytest.mark.parametrize("wheel, said", [
    (table(filename=WHEEL), f"{WHEEL}: it has no URL"),
    (table("https://evil.example/demo-1.0%2Bcpu-py3-none-any.whl"),
     "demo-1.0+cpu-py3-none-any.whl: its URL is not a file URL"),
], ids=["a filename key", "a percent-encoded name"])
def test_a_refused_file_is_named_by_what_names_it(run, capsys, wheel, said):
    assert run(lock(entry(wheel))) == 1
    assert said in capsys.readouterr().out


def test_an_accepted_file_with_no_name_to_show_is_named_by_its_place(run, capsys):
    assert run(lock(entry(table("https://t0!ken"), index=OTHER))) == 1
    assert f"wheel 1  sha256:{H1}" in capsys.readouterr().out


def test_the_digest_is_the_one_issue_11_gives(run, capsys):
    assert run(lock(entry(pypi(SDIST, H2), pypi(digest=H1), index=OTHER))) == 1
    assert (f"demo==1.0 @ registry+{OTHER}#files-sha256={DIGEST_OF_H1_H2}"
            in capsys.readouterr().out)


@pytest.mark.parametrize("digests, same", [
    ((H1, H2), True), ((H2, H1), True), ((H1, H2, H1), True),
    ((H1,), False), ((H1, H2, "c" * 64), False), ((H1, "c" * 64), False),
], ids=["as it was", "other order", "one twice", "removed", "added", "replaced"])
def test_the_key_follows_the_distinct_hashes(run, isolated_cache, digests, same):
    waive(isolated_cache, {key(H1, H2): ["source-unreadable"]})
    wheels = [table(f"{PACKAGES}/{n}.whl", digest) for n, digest in enumerate(digests)]
    assert run(lock(entry(*wheels, index=OTHER))) == (0 if same else 1)


@pytest.mark.parametrize("index, named", [
    ("https://u:pw!9@Other.Example/simple/?token=s3cr3t#frag", OTHER),
    ("https://Other.Example:8443/A/Simple/", "https://other.example:8443/A/Simple"),
    ("../links/", "../links/"),
    ("//t0!ken@Other.Example/simple/", "//other.example/simple"),
    ("file:///srv/Links/", "file:///srv/Links"),
    ("https://other.example/a:b@c", "https://other.example/a:b@c"),
    ("../li\x1bnks", "../li?nks"),
    ("https://other.example/si\x1bmple", "https://other.example/si?mple"),
])
def test_the_key_names_the_index(run, capsys, index, named):
    assert run(lock(entry(table(path=f"x/{WHEEL}"), index=index))) == 1
    out = capsys.readouterr().out
    assert f"INCOMPLETE {key(H1, index=named)}  " in out
    assert "t0!ken" not in out and "\x1b" not in out


@pytest.mark.parametrize("index, named", [
    ("https://dl.example/t0!ken/org/python/simple/",
     "https://dl.example/t0!ken/org/python/simple"),
    ("name@h.test/simple", "name@h.test/simple"),
], ids=["a token in the path", "a name before an at sign, with no scheme"])
def test_what_a_path_holds_is_part_of_the_key_and_printed(run, capsys, index, named):
    """As the README says: what is kept out is before a URL's host, or a query."""
    assert run(lock(entry(table(path=f"x/{WHEEL}"), index=index))) == 1
    assert f"INCOMPLETE {key(H1, index=named)}  " in capsys.readouterr().out


def test_each_accepted_file_is_printed_with_its_hash(run, capsys):
    assert run(lock(entry(table(f"https://other.example/f/{WHEEL}", H1),
                          sdist=table(path=f"../links/{SDIST}", digest=H2), index=OTHER))) == 1
    out = capsys.readouterr().out
    assert f"{WHEEL}  sha256:{H1}" in out and f"{SDIST}  sha256:{H2}" in out
    assert "other.example/f/" not in out


SECRETS = ("pw!9", "s3cr3t", "u:", "t0!ken")


@pytest.mark.parametrize("text", [
    entry(table(f"https://u:pw!9@other.example/{WHEEL}?t=s3cr3t"),
          index="https://u:pw!9@other.example/simple?token=t0!ken"),
    entry(table(f"https://u:pw!9@other.example/{WHEEL}?t=s3cr3t", None),
          table("https://t0!ken@other.example"), table("https://t0!ken"),
          index="https://u:pw!9@other.example/simple?token=t0!ken"),
    entry(table(f"https://u:pw!9@files.pythonhosted.org/packages/{WHEEL}?t=s3cr3t"),
          table("https://t0!ken"), table(f"{PACKAGES}/{WHEEL}?token=t0!ken")),
], ids=["another index", "another index, unhashed", "PyPI"])
@pytest.mark.parametrize("waived", [False, True], ids=["failing", "waived"])
def test_no_credential_reaches_a_key_a_file_or_the_output(
        run, isolated_cache, capsys, text, waived):
    waive(isolated_cache, {key(H1): ["source-unreadable"]} if waived else {})
    run(lock(entry(pypi("good-1.0-py3-none-any.whl"), name="good"), text),
        lines=("demo==1.0", "good==1.0"))
    captured = capsys.readouterr()
    for secret in SECRETS:
        assert secret not in captured.out + captured.err + stored(isolated_cache)


@pytest.mark.parametrize("entries, shown", [
    ((entry(pypi(), version="1.0\\u001b"),), f"demo==1.0? @ registry+{PYPI}  "),
    ((), "demo==1.0?  "),
], ids=["judged", "with no entry"])
def test_a_control_character_in_a_version_does_not_reach_the_terminal(
        run, capsys, entries, shown):
    assert run(lock(*entries), lines=("demo==1.0\x1b",)) == 1
    out = capsys.readouterr().out
    assert f"INCOMPLETE {shown}" in out and "\x1b" not in out


def test_a_control_character_in_a_name_does_not_reach_the_terminal(
        guarddog, tmp_path, capsys):
    requirements, path = tmp_path / "requirements.txt", tmp_path / "uv.lock"
    requirements.write_text("")
    path.write_text(lock(entry(pypi(), name="de\\u001bmo")))
    assert gc.main(["guarddog-cached", "--lock", str(path), str(requirements)]) == 1
    out = capsys.readouterr().out
    assert "uv lock --upgrade-package de?mo" in out and "\x1b" not in out


def test_an_entry_no_line_names_is_still_judged_by_guarddog_cached(
        guarddog, tmp_path, capsys):
    guarddog.answer("good", "1.0", clean_report("good"))
    requirements, path = tmp_path / "requirements.txt", tmp_path / "uv.lock"
    requirements.write_text("good==1.0\n")
    path.write_text(lock(entry(pypi("good-1.0-py3-none-any.whl"), name="good"),
                         entry(table(f"https://evil.example/{WHEEL}"))))
    assert gc.main(["guarddog-cached", "--lock", str(path), str(requirements)]) == 1
    assert f"INCOMPLETE demo==1.0 @ registry+{PYPI}" in capsys.readouterr().out


# --- entries and lines --------------------------------------------------------

def test_a_pin_with_no_registry_entry_is_incomplete(run, guarddog, capsys, isolated_cache):
    waive(isolated_cache, {"demo==1.0": ["source-unidentified", "source-unreadable"]})
    assert run(lock()) == 1
    out = capsys.readouterr().out
    assert "demo==1.0  (source-unidentified)" in out and "cannot be waived" in out
    assert guarddog.scans() == []


FROM_PYPI = entry(pypi(digest=H1))
FROM_OTHER = entry(pypi(digest=H2), index=OTHER)


@pytest.mark.parametrize("flags", FLOWS.values(), ids=FLOWS)
@pytest.mark.parametrize("entries", [(FROM_PYPI, FROM_OTHER), (FROM_OTHER, FROM_PYPI)],
                         ids=["PyPI first", "PyPI last"])
@pytest.mark.parametrize("lines", [
    ("demo==1.0 ; sys_platform == 'linux'", "demo==1.0 ; sys_platform != 'linux'"),
    ("demo==1.0",),
], ids=["both exported", "one exported"])
def test_one_version_from_two_indexes_is_one_scan_and_one_incomplete(
        run, guarddog, capsys, entries, flags, lines):
    assert run(lock(*entries), *flags, lines=lines) == 1
    out = capsys.readouterr().out
    assert guarddog.scans() == ["demo==1.0"]
    assert "clean 1 · advisory findings 0 · BLOCKED 0 · INCOMPLETE 1" in out
    assert f"INCOMPLETE {key(H2)}" in out


def test_a_good_entry_does_not_stand_for_a_bad_one_of_the_same_pin(run, guarddog, capsys):
    assert run(lock(FROM_PYPI, entry(table(f"https://evil.example/{WHEEL}")))) == 1
    assert guarddog.scans() == ["demo==1.0"]
    assert "INCOMPLETE 1" in capsys.readouterr().out


@pytest.mark.parametrize("one, exit_, tally", [
    (FROM_PYPI, 0, "clean 1 "),
    (entry(table(f"https://evil.example/{WHEEL}")), 1, "INCOMPLETE 1\n"),
], ids=["scanned", "refused"])
def test_the_same_entry_twice_is_counted_once(run, capsys, one, exit_, tally):
    assert run(lock(one, one)) == exit_
    out = capsys.readouterr().out
    assert "1 packages to evaluate" in out and tally in out


def test_the_time_budget_never_skips_the_check(run, guarddog, capsys):
    head = lock(entry(table(f"https://evil.example/{WHEEL}")),
                entry(pypi("good-1.0-py3-none-any.whl"), name="good"))
    assert run(head, "--time-budget", "0", lines=("demo==1.0", "good==1.0")) == 1
    out = capsys.readouterr().out
    assert f"INCOMPLETE demo==1.0 @ registry+{PYPI}" in out
    assert "[skipped] good==1.0" in out and guarddog.scans() == []


@pytest.mark.parametrize("head", [
    entry(pypi(digest=H1), index=OTHER),
    entry(table(f"https://evil.example/{WHEEL}")),
], ids=["another index", "bad files"])
def test_a_clean_pypi_result_does_not_clear_other_code(run, guarddog, isolated_cache, head):
    assert run(lock(FROM_PYPI)) == 0
    before = stored(isolated_cache)
    assert "demo==1.0@2.9.0" in before
    assert run(lock(head)) == 1
    assert guarddog.scans() == ["demo==1.0"]
    assert stored(isolated_cache) == before


# --- --changed-since ----------------------------------------------------------

BROKEN = [row for row, (_, _, waivable) in ROWS.items() if not waivable]


@pytest.mark.parametrize("row", BROKEN)
def test_a_broken_entry_the_base_had_still_fails(run, capsys, row):
    head = lock(ROWS[row][0])
    assert run(head, *CHANGED, base=head) == 1
    assert "Nothing to scan." not in capsys.readouterr().out


def test_a_broken_entry_no_line_exports_still_fails_beside_nothing_new(run, capsys):
    head = lock(FROM_PYPI, entry(table(f"https://evil.example/{WHEEL}")))
    assert run(head, *CHANGED, base=head) == 1
    assert "1 of 2 packages are new or changed since base." in capsys.readouterr().out


def test_another_index_the_base_had_is_left_to_a_full_scan(run, guarddog, capsys):
    head = lock(FROM_OTHER)
    assert run(head, *CHANGED, base=head) == 0
    assert "Nothing to scan." in capsys.readouterr().out
    assert run(head, base=head) == 1


@pytest.mark.parametrize("base, head", [
    (entry(pypi()), entry(pypi(), index=OTHER)),
    (entry(pypi(digest=H1), index=OTHER), entry(pypi(digest=H2), index=OTHER)),
    (entry(pypi(), index=OTHER), entry(pypi(), index="https://third.example/simple")),
    (entry(pypi(digest=H1), index=OTHER), entry(pypi(), pypi(SDIST, H2), index=OTHER)),
    (entry(pypi()), entry(table(f"https://evil.example/{WHEEL}", H2))),
    (entry(pypi(digest=H1)), entry(pypi(digest=H2))),
    (entry(pypi()), entry(pypi(), sdist=pypi(SDIST, H2))),
    (entry(pypi()), entry(pypi("demo-1.0-py2-none-any.whl"))),
    (entry(pypi(), index=OTHER), entry(pypi())),
    (entry(pypi(digest=H1)) + entry(sdist=pypi(SDIST, H2)),
     entry(pypi(digest=H1), sdist=pypi(SDIST, H2))),
    (entry(pypi()), entry(pypi(), version="1.0.0")),
], ids=["index", "hash from another index", "from one other index to another",
        "file from another index", "file URL and hash", "hash", "one more file",
        "another file name", "back to PyPI", "files the base split over two entries",
        "the version written another way"])
def test_the_same_version_changed_is_never_nothing_to_scan(run, capsys, base, head):
    pin = "demo==1.0.0" if 'version = "1.0.0"' in head else "demo==1.0"
    run(lock(head), *CHANGED, base=lock(base), lines=(pin,))
    out = capsys.readouterr().out
    assert "Nothing to scan." not in out
    assert "0 of" not in out


@pytest.mark.parametrize("base, head", [
    (entry(pypi(), sdist=pypi(SDIST, H2)), entry(pypi())),
    (entry(pypi()), entry(table(f"{PACKAGES}/{WHEEL}", size=1, **{"upload-time": "t"}))),
    (entry(pypi()), entry(table(f"{HOST}/packages/00/11/{'2' * 60}/{WHEEL}"))),
    (entry(pypi(), index=PYPI), entry(pypi(), index=PYPI + "/")),
    (entry(pypi(), index=PYPI + "/"), entry(pypi(), index=PYPI)),
    (entry(pypi()), entry(pypi("demo-1.0-py3-none-an%79.whl"))),
], ids=["a file gone", "size and upload time", "another folder", "slash added",
        "slash taken away", "a name encoded another way"])
def test_what_adds_no_file_is_no_change(run, guarddog, capsys, base, head):
    assert run(lock(head, head="version = 1\nrevision = 3\n"), *CHANGED, base=lock(base)) == 0
    assert "0 of 1 packages are new or changed since base." in capsys.readouterr().out
    assert guarddog.scans() == []


def test_a_move_back_to_pypi_is_scanned(run, guarddog):
    assert run(lock(entry(pypi())), *CHANGED, base=lock(entry(pypi(), index=OTHER))) == 0
    assert guarddog.scans() == ["demo==1.0"]


def test_without_a_lock_at_the_ref_everything_is_checked(repo, tools, guarddog, capsys):
    git_in(repo, "commit", "-q", "--allow-empty", "-m", "no lock")
    git_in(repo, "tag", "base")
    commit(repo, lock(FROM_OTHER))
    tools.on("uv", "export", write_output="demo==1.0\n")
    assert cli.main(["scan", *CHANGED]) == 1
    assert f"INCOMPLETE {key(H2)}" in capsys.readouterr().out


#: What the gate refuses at the base, and the repair of it in the working lock.
REPAIRED = {
    "a bad file deleted": entry(pypi(), table(f"https://evil.example/{WHEEL}", H2)),
    "a file moved to PyPI's host": entry(table(f"https://evil.example/{WHEEL}")),
    "another project's file deleted": entry(pypi(), pypi("evil-1.0-py3-none-any.whl", H2)),
    "a file with no hash deleted": entry(pypi(), pypi(SDIST, None)),
    "a second kind of source taken away":
        entry(pypi(), source=f'{{ registry = "{PYPI}", virtual = "v" }}'),
    "a kind nobody knows taken away":
        entry(pypi(), source=f'{{ registry = "{PYPI}", warehouse = "w" }}'),
}


@pytest.mark.parametrize("before", REPAIRED.values(), ids=REPAIRED)
def test_a_repaired_entry_is_scanned(run, guarddog, capsys, before):
    assert run(lock(FROM_PYPI), *CHANGED, base=lock(before)) == 0
    assert "1 of 1 packages are new or changed since base." in capsys.readouterr().out
    assert guarddog.scans() == ["demo==1.0"]


def test_a_release_at_the_base_does_not_hide_what_comes_after_it(run, capsys):
    head = lock(FROM_PYPI, entry(source='{ directory = "../lib" }', name="lib"))
    lines = ("demo==1.0", "../lib")
    assert run(head, *CHANGED, base=head, lines=lines) == 0
    assert "0 of 2 packages are new or changed since base." in capsys.readouterr().out


def test_a_base_entry_with_no_identity_vouches_for_nothing(run, capsys):
    """An index can be named to spell the key of another index's release."""
    digest = key(H1, index="../links").rpartition("=")[2]
    wheel = f"x/{WHEEL}"
    base = lock(entry(table(path=wheel, digest=None), index=f"../links#files-sha256={digest}"))
    head = lock(entry(table(path=wheel), index="../links"))
    assert run(head, *CHANGED, base=base) == 1
    assert "1 of 1 packages are new or changed since base." in capsys.readouterr().out


def test_a_pin_whose_files_are_unknown_is_not_one_the_base_had():
    held = sources.baseline(tomllib.loads(lock(FROM_PYPI)))
    assert not held.pins(sources.Source(sources.REGISTRY, "demo==1.0", "demo==1.0",
                                        "demo", "1.0"))


#: What uv 0.12.5 writes for a workspace root with no members.
NOTHING_LOCKED = 'version = 1\nrevision = 3\nrequires-python = ">=3.14"\n'


def test_a_base_that_locks_nothing_vouches_for_nothing(run, guarddog, capsys):
    assert run(lock(FROM_PYPI), *CHANGED, base=NOTHING_LOCKED) == 0
    assert "1 of 1 packages are new or changed since base." in capsys.readouterr().out
    assert guarddog.scans() == ["demo==1.0"]


@pytest.mark.parametrize("bad", [
    '[[package]]\nversion = "1"\n', '[[package]]\nname = "x"\n',
], ids=["no name", "no version"])
def test_a_base_entry_that_cannot_be_read_takes_nothing_from_the_others(run, capsys, bad):
    assert run(lock(FROM_PYPI), *CHANGED, base=lock(bad, FROM_PYPI)) == 0
    assert "0 of 1 packages are new or changed since base." in capsys.readouterr().out


def test_a_base_entry_that_is_not_a_table_vouches_for_nothing(run, capsys):
    assert run(lock(FROM_PYPI), *CHANGED, base="version = 1\npackage = [1]\n") == 0
    assert "1 of 1 packages are new or changed since base." in capsys.readouterr().out


@pytest.mark.parametrize("base", [
    b"this is [not toml", b'version = "\xff"\n', b"a = " + b"[" * 100_000,
    b'version = 1\npackage = "x"\n', b"version = 1\npackage = 1\n",
    b"manifest = 1\npackage = []\n",
], ids=["not toml", "not utf-8", "nested too deep", "packages a string", "packages a number",
        "a manifest that is not a table"])
def test_a_base_lock_that_cannot_be_read_stops(repo, tools, guarddog, capsys, base):
    (repo / "uv.lock").write_bytes(base)
    git_in(repo, "add", "uv.lock")
    git_in(repo, "commit", "-q", "-m", "base")
    git_in(repo, "tag", "base")
    commit(repo, lock(FROM_PYPI))
    tools.on("uv", "export", write_output="demo==1.0\n")
    assert cli.main(["scan", *CHANGED]) == 2
    assert "uv.lock at base cannot be read" in capsys.readouterr().out
    assert guarddog.scans() == []


# --- upgrade-safe -------------------------------------------------------------

def test_a_candidate_with_other_code_is_not_adopted(repo, tools, guarddog, capsys):
    old = lock(FROM_PYPI)
    (repo / "uv.lock").write_text(old)
    tools.on("uv", "lock --upgrade", write_lock=lock(FROM_OTHER))
    tools.on("uv", "export", write_output="demo==1.0\n")
    assert cli.main(["upgrade-safe"]) == 1
    assert (repo / "uv.lock").read_text() == old
    assert [c["args"][0] for c in tools.calls("uv")] == ["lock", "export"]


# --- what cannot be read ------------------------------------------------------

UNREADABLE = {
    "not toml": "this is [not toml",
    "packages not a list": 'version = 1\npackage = "x"\n',
    "a nameless entry": '[[package]]\nversion = "1.0"\n',
    "a name that is not text": '[[package]]\nname = 1\nversion = "1.0"\n',
    "nested too deep": "a = " + "[" * 100_000,
    "a manifest that is not a table": "manifest = 1\n" + lock(FROM_PYPI),
    "members that are not a list": "manifest = { members = 1 }\n" + lock(FROM_PYPI),
}


@pytest.mark.parametrize("text", UNREADABLE.values(), ids=UNREADABLE)
def test_an_unreadable_lock_fails_the_scan(run, guarddog, text):
    assert run(text) == 1
    assert guarddog.scans() == []


@pytest.mark.parametrize("text", UNREADABLE.values(), ids=UNREADABLE)
def test_an_unreadable_lock_passes_no_pin_to_guarddog_cached(
        guarddog, tmp_path, capsys, text):
    requirements, path = tmp_path / "requirements.txt", tmp_path / "uv.lock"
    requirements.write_text("demo==1.0\n")
    path.write_text(text)
    assert gc.main(["guarddog-cached", "--lock", str(path), str(requirements)]) == 1
    out = capsys.readouterr().out
    assert "could not be read" in out
    assert "demo==1.0  (source-unidentified)" in out
    assert guarddog.scans() == []


def test_a_lock_that_is_not_there_passes_no_pin(guarddog, tmp_path, capsys):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("demo==1.0\n")
    nowhere = str(tmp_path / "nowhere.lock")
    assert gc.main(["guarddog-cached", "--lock", nowhere, str(requirements)]) == 1
    out = capsys.readouterr().out
    assert "could not be read (FileNotFoundError)" in out
    assert "demo==1.0  (source-unidentified)" in out and guarddog.scans() == []


def test_beside_an_unreadable_lock_a_line_that_is_no_pin_is_still_told(
        guarddog, tmp_path, capsys):
    requirements, path = tmp_path / "requirements.txt", tmp_path / "uv.lock"
    requirements.write_text("demo @ https://h.test/demo.tar.gz\n")
    path.write_text("this is [not toml")
    assert gc.main(["guarddog-cached", "--lock", str(path), str(requirements)]) == 1
    assert "an archive with no hash in uv.lock" in capsys.readouterr().out


def test_a_lock_that_locks_nothing_is_read_by_guarddog_cached(guarddog, tmp_path, capsys):
    requirements, path = tmp_path / "requirements.txt", tmp_path / "uv.lock"
    requirements.write_text("")
    path.write_text(NOTHING_LOCKED)
    assert gc.main(["guarddog-cached", "--lock", str(path), str(requirements)]) == 0
    assert "could not be read" not in capsys.readouterr().out


def test_a_lock_that_locks_nothing_vouches_for_no_pin(run, guarddog, tmp_path, capsys):
    assert run(NOTHING_LOCKED) == 1  # the export is not known to be whole
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("demo==1.0\n")
    capsys.readouterr()
    assert gc.main(["guarddog-cached", "--lock", "uv.lock", str(requirements)]) == 1
    assert "demo==1.0  (source-unidentified)" in capsys.readouterr().out
    assert guarddog.scans() == []


@pytest.mark.parametrize("more", [
    'sdist = "x"\n', "sdist = 1\n", 'wheels = 1\n', 'wheels = [1]\n',
])
def test_files_of_the_wrong_shape_are_refused_not_a_traceback(run, guarddog, capsys, more):
    assert run(lock(entry() + more)) == 1
    assert "it is not a table" in capsys.readouterr().out
    assert guarddog.scans() == []


# --- guarddog-cached without a lock -------------------------------------------

NOT_CHECKED = "which index and files each pin comes from was not checked"


@pytest.mark.parametrize("report, exit_", [
    (clean_report("demo"), 0), (clean_report("demo", risks=[risk("high")]), 1),
], ids=["clean", "blocked"])
def test_without_a_lock_it_says_once_that_sources_were_not_checked(
        guarddog, tmp_path, capsys, report, exit_):
    guarddog.answer("demo", "1.0", report)
    guarddog.answer("good", "1.0", clean_report("good"))
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("demo==1.0\ngood==1.0\n")
    assert gc.main(["guarddog-cached", str(requirements)]) == exit_
    assert capsys.readouterr().out.count(NOT_CHECKED) == 1


def test_without_a_pin_there_is_no_source_to_say_was_unchecked(guarddog, tmp_path, capsys):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("./somewhere\n")
    assert gc.main(["guarddog-cached", str(requirements)]) == 1
    assert NOT_CHECKED not in capsys.readouterr().out


def test_with_a_lock_nothing_is_said_of_unchecked_sources(run, capsys, tmp_path):
    assert run(lock(FROM_PYPI)) == 0
    assert NOT_CHECKED not in capsys.readouterr().out
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("demo==1.0\n")
    assert gc.main(["guarddog-cached", "--lock", "uv.lock", str(requirements)]) == 0
    assert NOT_CHECKED not in capsys.readouterr().out


def test_a_lock_is_judged_by_guarddog_cached_itself(run, guarddog, tmp_path, monkeypatch,
                                                    capsys):
    assert run(lock(FROM_OTHER)) == 1
    capsys.readouterr()
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("demo==1.0\n")
    assert gc.main(["guarddog-cached", "--lock", "uv.lock", str(requirements)]) == 1
    assert f"INCOMPLETE {key(H2)}" in capsys.readouterr().out
    assert guarddog.scans() == []


@pytest.mark.parametrize("index", [
    "https://u:pw!9?x@other.example/simple", "https://u:pw!9#x@other.example/simple",
    "https://u:pw!9/x@other.example/simple", "https://[pw!9/simple",
])
def test_an_index_that_cannot_be_taken_apart_is_not_shown(run, capsys, index):
    assert run(lock(entry(pypi(), index=index))) == 1
    out = capsys.readouterr().out
    assert "demo==1.0 @ no registry  (source-unidentified)" in out and "pw!9" not in out


#: URLs whose last part reads as a file's name and holds a password or token.
SECRET_AS_FILE = {
    "user before a host that reads as an sdist": "https://u:pw!9@host-1.0.tar.gz",
    "a token for a host": "https://t0!ken-1.0.tar.gz",
    "a slash in the password": "https://u:x/pw!9@host-1.0.tar.gz",
    "no scheme": "//u:pw!9@host-1.0.zip",
    "an encoded at sign": "https://files.test/pw!9%40host-1.0.tar.gz",
    "a query that holds a slash": "https://files.test/f?t=x/pw!9",
    "a fragment that holds a slash": "https://files.test/f#x/pw!9",
}


@pytest.mark.parametrize("index", [PYPI, OTHER], ids=["PyPI", "another index"])
@pytest.mark.parametrize("url", SECRET_AS_FILE.values(), ids=SECRET_AS_FILE)
def test_no_password_is_printed_as_a_files_name(run, isolated_cache, capsys, url, index):
    assert run(lock(entry(table(url), index=index))) == 1
    captured = capsys.readouterr()
    for secret in ("pw!9", "t0!ken"):
        assert secret not in captured.out + captured.err + stored(isolated_cache)


@pytest.mark.parametrize("flags", FLOWS.values(), ids=FLOWS)
@pytest.mark.parametrize("source", [
    '{ virtual = "v", warehouse = "w" }', '{ virtual = "v", editable = "e" }',
    '{ git = "https://h.test/p", url = "https://h.test/p.tar.gz" }',
    '{ directory = "d", url = "https://h.test/p.tar.gz" }',
    '{ editable = ".", git = "https://h.test/p" }',
    '{ git = "https://h.test/p", subdirectory = "s" }',
])
def test_two_kinds_are_incomplete_without_a_registry_among_them(run, capsys, source, flags):
    head = lock(entry(source=source))
    assert run(head, *flags, base=head, lines=()) == 1
    out = capsys.readouterr().out
    assert "demo==1.0" in out and "Nothing to scan." not in out


def test_a_url_source_with_a_subdirectory_is_one_kind(run, capsys):
    head = lock(entry(source='{ url = "https://h.test/p.tar.gz", subdirectory = "s" }'))
    assert run(head, lines=()) == 0


@pytest.mark.parametrize("url", [
    "https://user:pw!9-1.0.zip", "https://h.test/x%3Ftoken%3Dpw!9-1.0.tar.gz",
    "https://h.test/u%3Apw!9%40h-1.0.tar.gz",
], ids=["password read as a version", "an encoded query", "an encoded user"])
@pytest.mark.parametrize("index", [PYPI, OTHER], ids=["PyPI", "another index"])
def test_no_secret_in_a_files_name_is_printed(run, capsys, url, index):
    assert run(lock(entry(table(url), index=index))) == 1
    assert "pw!9" not in capsys.readouterr().out


@pytest.mark.parametrize("name", ["demo-1.0.whl", "demo-1.0.tar.bz2", "demo-1.0-py3.egg"])
def test_a_file_name_that_does_not_parse_is_still_named(run, capsys, name):
    assert run(lock(entry(pypi(name)))) == 1
    assert f"{name}: its name is not that of a wheel" in capsys.readouterr().out
    assert run(lock(entry(table(f"https://h.test/f/{name}"), index=OTHER))) == 1
    assert f"{name}  sha256:{H1}" in capsys.readouterr().out


def test_a_new_file_with_an_odd_name_is_still_a_change(run, capsys):
    """Whatever may be printed of a name, every file counts in the comparison."""
    base = lock(entry(pypi()))
    head = lock(entry(pypi(), pypi("demo-1.0-py3-none-an~y.whl", H2)))
    run(head, *CHANGED, base=base)
    assert "1 of 1 packages are new or changed since base." in capsys.readouterr().out


@pytest.mark.parametrize("index", [
    "u:pw!9@h.test/simple", "https:/u:pw!9@h.test/simple", "https:\\\\u:pw!9@h.test/simple",
    "https:///u:pw!9@h.test/simple", "https:/h.test/simple?token=pw!9",
])
def test_an_index_that_is_nearly_a_url_is_not_shown(run, capsys, index):
    assert run(lock(entry(pypi(), source=f"{{ registry = '{index}' }}"))) == 1
    out = capsys.readouterr().out
    assert "demo==1.0 @ no registry  (source-unidentified)" in out and "pw!9" not in out
    assert "one registry that can be shown" in out


def test_a_local_index_keeps_an_at_sign_in_its_path(run, capsys):
    index = "/home/a@corp.test/links"
    assert run(lock(entry(table(path=f"x/{WHEEL}"), index=index))) == 1
    assert f"INCOMPLETE {key(H1, index=index)}  " in capsys.readouterr().out


@pytest.mark.parametrize("flags", FLOWS.values(), ids=FLOWS)
@pytest.mark.parametrize("lines", [(), ("good==1.0",)], ids=["nothing exported", "a pin"])
def test_a_lock_that_cannot_be_read_is_exit_1_whatever_is_exported(run, capsys, lines, flags):
    entries = (entry(pypi("good-1.0-py3-none-any.whl"), name="good"),) if lines else ()
    broken = "manifest = 1\n" + lock(*entries)
    assert run(broken, *flags, lines=lines) == 1
    assert "uv.lock  (source-unidentified)" in capsys.readouterr().out
