# supply-chain-guards

A supply-chain gate for Python repositories that lock their dependencies with
uv. Before a dependency upgrade is adopted, every package in the candidate
`uv.lock` is checked against known advisories ([OSV](https://osv.dev)) and
read by [GuardDog](https://github.com/DataDog/guarddog)'s static analysis;
both read it in a private copy of the project, and `uv.lock` is replaced only
if both pass.

GuardDog results are cached machine-wide, keyed on what was scanned (a
package version, or a git commit) and the GuardDog version, so what was scanned
for one repository is not scanned again for the next.

It comes in three parts:

- **a command-line tool**, `supply-chain-guards`, with `guarddog-cached` and
  `guarddog-review`;
- **a reusable GitHub workflow** that runs the gate on pull requests;
- **a Claude Code plugin** with the `waiver-review` skill, for deciding a
  GuardDog finding. Installing it also installs
  [agent-guards](https://github.com/bgunyel/agent-guards).

## Install the tool

Once per machine, with GuardDog and osv-scanner beside it:

```bash
uv tool install git+https://github.com/bgunyel/supply-chain-guards@supply-chain-guards--v0.3.0
uv tool install guarddog
brew install osv-scanner   # or a release binary from github.com/google/osv-scanner
```

It is installed as a tool, not added to a project, so it stays out of every
project's `uv.lock`: the scanner is not a dependency of the code it vets.

## Use it

In the root of a repository with a `uv.lock`:

| Command | What it does |
|---|---|
| `supply-chain-guards audit` | OSV/GHSA advisories against the committed `uv.lock`, less those [accepted](#accepting-an-advisory) |
| `supply-chain-guards scan` | GuardDog on every package in `uv.lock`, through the cache |
| `supply-chain-guards verify` | `audit`, then `scan` |
| `supply-chain-guards upgrade-safe` | [Resolve and scan an upgrade in a private copy](#how-upgrade-safe-works), with builds turned off, and replace `uv.lock` only if both scans pass |
| `supply-chain-guards upgrade` | Upgrade to releases older than 7 days, with no scan |

`scan`, `verify` and `upgrade-safe` take `--time-budget SECONDS`, which stops
starting new GuardDog scans after that long and exits 75 (unfinished is not
a pass: run it again, and the cache carries it on), and `--scan-timeout
SECONDS` for one scan (for a git source, the fetch and the scan each get that
long). `scan --changed-since REF` scans only what `uv.lock`
did not pin at `REF`: a new version, a new source, or, for a PyPI release, a
file it did not list, or an entry that did not pass at `REF`. A registry entry
that can never be waived is reported even when `REF` had it: see
[whose release a pin is](#whose-release-a-pin-is).

Exit codes: 0 passed; 1 the gate failed or a step it needs failed; 2 the
command cannot run here; 75 unfinished; 130 interrupted; 143 terminated. The
exit codes of osv-scanner and uv are not passed on: a finding and a tool that
failed are both 1. When osv-scanner ends with neither 0 nor 1, the output says
that the scan did not finish cleanly. Every ending of `upgrade-safe` before
the new lock is adopted leaves `uv.lock` as it was, a kill and a closed
terminal included: until then nothing writes it. If `uv sync` fails, or is
interrupted or terminated, after the adoption, the new lock stays.

A repository's Makefile can keep its targets as thin wrappers:

```make
audit:        ; supply-chain-guards audit
scan:         ; supply-chain-guards scan
verify:       ; supply-chain-guards verify
upgrade-safe: ; supply-chain-guards upgrade-safe
```

### How `upgrade-safe` works

1. It copies what uv needs to resolve into a new folder in the temporary
   directory, that only you can open: `pyproject.toml`, `uv.lock`, `uv.toml`,
   `.python-version` and `.python-versions`, what uv reads of each workspace
   member and each path dependency inside the repository, and the wheels and
   archives given by a relative path.
2. It locks the copy with `uv --project <copy> lock --upgrade --no-build
   --binary`, and runs both scans on the result. The repository's `uv.lock` stays
   the old one for as long as this takes. Every tool is started in the
   repository, as `uv lock` there would be, and is told where the copy is: uv by
   `--project`, the scanners by the path of its lock. So what is decided by that
   folder means what it did: a version manager's shim on `PATH` picks the same
   uv, osv-scanner, GuardDog and Python, and uv reads a relative path in
   `.python-version` or in your own, or the `home` of an environment, as before.
   uv writes nothing in the repository. `UV_PROJECT_ENVIRONMENT` names the
   repository's environment (`.venv`, or the one you set it to), which the copy
   does not have, and `PROJECT_ROOT` names the copy, for uv only.
   `UV_PROJECT` and `UV_WORKING_DIR` are not passed on to it. An empty
   `uv.toml` and `pyproject.toml` above the copy keep uv from reading anything
   planted higher up. A `.guarddog-cache.json` in the repository, which `scan`
   and `verify` remove, is left there.
3. When both scans have passed, it compares the repository with what it copied.
   If `uv.lock` or another copied file has changed, is gone or has become a
   link, or a `uv.toml`, a `.python-version` or a workspace member has appeared,
   it adopts nothing, names it and exits 1. Completed scans are cached, so
   another run is short. Settings outside the repository are not compared.
4. It writes the scanned candidate to a new file beside `uv.lock`, reads the
   files once more, `uv.lock` last and without starting uv, and renames the new
   file over `uv.lock`, which keeps its permissions: a reader sees the old file
   or the new one. This needs the repository's folder to be writable. What is
   left open is that last reading and the rename: an edit made to a file after
   it was read there is not seen.
5. It runs `uv sync --all-groups --locked` in the repository. A plain `uv sync`
   would rewrite a lock that does not fit the project, with versions no scan
   has read. If the sync fails, the new lock stays and the run exits 1: fix
   what uv reports and run the same command again, or, if the lock does not
   fit, run `upgrade-safe` again. Do not run `uv lock`, even where uv advises it.

The copy is removed however the run ends, except when it is killed or its
terminal closes: it may then stay in the temporary directory, never in the
repository. A run killed while it replaces `uv.lock` can leave a file named
`uv.lock.upgrade-safe-` and 16 hex digits beside the old lock. The next run
says so, never reads it and does not delete it: you can.

### What `upgrade-safe` refuses

The copy has to resolve to what the repository itself would. Where that is not
certain, `upgrade-safe` exits 2 before anything is resolved, names what stands
in the way, and changes nothing. Each of these, but for the first, could work
with earlier versions:

| Refused | The way out |
|---|---|
| `uv.lock` is a link | make it a file |
| a path that leads outside the repository, by `..` or through a link: a path dependency, a workspace member, an absolute `exclude` pattern, a `file://` or bare-path reference | bring the package into the repository, or depend on it from an index, git or a URL |
| an absolute path back into the repository, a workspace's `members` or `exclude` pattern included | write it relative; in a `[project]` requirement, as `name @ file:///${PROJECT_ROOT}/path` |
| a local package folder (`find-links`) or a local index (a folder or a `file://` URL), inside the repository too, set in the project, in your or the system's `uv.toml`, in `UV_CONFIG_FILE` or in `UV_FIND_LINKS`, `UV_INDEX`, `UV_DEFAULT_INDEX`, `UV_INDEX_URL` or `UV_EXTRA_INDEX_URL` | serve it over http or https, or depend on each wheel by path. A package locked from a local folder has no hash, so an upgrade that took one never passed |
| a relative path in an environment variable uv reads: `UV_CACHE_DIR`, `UV_CONFIG_FILE`, `UV_PYTHON` (a version or a name is no path), `UV_PYTHON_INSTALL_DIR`, `UV_PYTHON_CACHE_DIR`, `UV_PYTHON_BIN_DIR`, `UV_PYTHON_SEARCH_PATH`, `UV_PYTHON_DOWNLOADS_JSON_URL`, `UV_CREDENTIALS_DIR`, `NETRC`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `SSL_CLIENT_CERT`, `HOME`, `CONDA_PREFIX`, `XDG_CONFIG_DIRS` | make it absolute, or unset it |
| the `cache-dir` uv goes by is a relative path (`~` and `$HOME` are relative to uv), and neither `UV_CACHE_DIR` nor `UV_NO_CACHE` is set: uv would write its cache in the repository | make it absolute, or set `UV_CACHE_DIR` |
| a `${PROJECT_ROOT}` reference while `PROJECT_ROOT` is set to anything but the repository's root, a link to it included: uv would expand it to that, as written | unset it |
| `UV_FROZEN` is on: `uv lock --upgrade` then resolves nothing and reports success, so earlier versions said that they had updated a lock they had not | unset it |
| a `uv.toml`, or a `pyproject.toml` with `[tool.uv]`, above the repository, that uv would read | give the project a `[tool.uv]` table, even an empty one |
| uv would take a folder above the repository as the workspace root, by what its `pyproject.toml` says or by what `uv workspace dir` says | exclude the repository from that workspace, or give it a `[tool.uv.workspace]` of its own |
| `UV_PROJECT` or `UV_WORKING_DIR` leads to another folder than the repository's root | unset it |
| the temporary directory lies inside the repository | set `TMPDIR` to a folder outside it |
| the project, a member or a path dependency [needs a build](#what-upgrade-safe-will-not-build) for its metadata | state the metadata in `[[tool.uv.dependency-metadata]]`, or make it static |
| a folder that `members` match, with no `pyproject.toml` and a file somewhere in it, that `uv workspace list` does not say uv passes over (or a uv too old to have that command) | add it to `exclude`, or remove it |
| such a folder that the copy would hold files in: it holds a link to a member, which uv does not count as a file and the copy makes a real folder | add it to `exclude` |
| a file uv needs cannot be copied: unreadable, not a file, or a `pyproject.toml` that is not TOML; a variable in a path or `file://` reference other than `${PROJECT_ROOT}` | repair it |

Anything named `uv.lock.preupgrade` also stops it, as before: versions before
this one left that file when a run did not finish.

### Accepting an advisory

`audit`, `verify` and `upgrade-safe` fail on an advisory that osv-scanner
reports, so one with no fix you can take blocks every upgrade, one that removes
something worse included. A person can accept it, in a file committed to the
repository, `supply-chain/accepted-advisories.toml`:

```toml
schema = 1

[[accepted]]
id = "GHSA-rr9w-vmjp-9cg9"
package = "pillow"
version = "13.0.0"
reason = "Nothing in this lock uses ImageMath."
accepted = 2026-12-22
expires = 2027-03-22
```

**Who accepts.** A person. An agent may propose an entry in a pull request, and
the person who merges it accepts the advisory. **That reviewed merge is the only
control.** The tool cannot tell who wrote an entry, no guard stops an agent from
editing this file yet, and a local run applies an entry that is not committed.
The tool never writes to the file.

**What an entry covers.** One advisory, for one package at one version.

- `id` is any ID of the advisory, GHSA, PYSEC or CVE, as osv-scanner lists them.
- The package name is compared canonically (`Foo_Bar` is `foo-bar`), and the
  version exactly as `uv.lock` has it.
- Another version, another advisory of the package, or the same advisory for
  another package is refused.
- An advisory that has a fixed version can be accepted too, because a fix cannot
  always be taken. The run names the version, so that the entry gets removed.

**Dates.** `accepted` and `expires` are TOML dates, and today is the date in UTC.
`accepted` is not in the future. `expires` is the last day the entry works: not
before `accepted`, and at most 90 days after it. To renew an entry, open a new
pull request with a new `accepted` date and a reason that still holds.

`upgrade-safe` compares the entries with the candidate lock. An advisory that the
current lock has too is refused there like any other, unless an entry covers
it.

| Entry or file | What the run does |
|---|---|
| Malformed | fails and says why, even if the lock has no advisory |
| Expired | reports it, and fails only if its advisory is still in the lock |
| Unused: matches nothing osv-scanner found | reports it, so that you remove it; does not fail |

The file is malformed when it cannot be read, is not UTF-8 or is not TOML; when
`schema` is missing or is not 1; when a field is missing, unknown or of the
wrong type; when a string is empty, or `reason` is longer than one line; when a
date breaks a rule above; or when two entries have the same `id`, `package` and
`version`. One malformed entry fails the whole file.

**What a run says.** With the file there, the gate asks osv-scanner for a report
and prints its own list in place of osv-scanner's table. When the scan finishes,
every entry is named, with its reason and end date, and so is every advisory
nothing covers, with an entry ready to paste. Its `reason` is empty, so it is
malformed until a person writes one. **For the first advisory, commit a file that holds only
`schema = 1`** to get that list. With no file, osv-scanner prints as before.

An entry never passes a scan that did not finish: osv-scanner ending in anything
but 0 or 1, or in 1 with a report that is empty, cannot be read or names no
advisory, fails whatever is accepted.

`scan` and `upgrade` do not read the file.

### A repository's `osv-scanner.toml` is not read

osv-scanner takes its configuration from an `osv-scanner.toml` beside the lock,
which can ignore one advisory, or every one, with no reason and no end date. So
`audit`, `verify` and `upgrade-safe` give it an empty configuration
(`--config=/dev/null`). When anything of that name stands beside the lock, a
link or a directory included, each of them says so, whether the scan passes or
fails:

```
⚠ osv-scanner.toml is there and is not read.
```

The gate does not open it or follow it, and its being there changes no verdict
and no exit code. No flag or setting brings it back. A lock that passed only
because of it now fails. Move to a version the advisory does not affect, drop
the dependency, or [accept the advisory](#accepting-an-advisory) where the gate
says so on every run.

### What `upgrade-safe` will not build

To read the metadata of a package that has no wheel and no static metadata, uv
builds it, and a build runs the package's own code. So `upgrade-safe` resolves
with `uv lock --upgrade --no-build --binary`, which builds no dependency from an
index, a git repository or a source archive. One that would need it is refused,
before either scan and with `uv.lock` untouched:

- a release from an index that has no wheel, only a source archive, even where
  its metadata is static or stated in `[[tool.uv.dependency-metadata]]`;
- a git dependency, or a source archive given by URL or path, whose metadata
  uv cannot get without building it. A git dependency with a
  static `[project]` table still locks, and so does one whose metadata you
  state in `[[tool.uv.dependency-metadata]]`, since nothing is built.

uv's message names the package. No setting lets `upgrade-safe` build a
dependency from an index or git.

**Your own folders are refused by `upgrade-safe` itself**, with exit 2, before
uv runs. A build can read any file, so no copy is known to hold what it needs.
That is your project, its workspace members and path dependencies that are
folders, where:

- `dynamic` names `version`, `dependencies`, `optional-dependencies` or
  `requires-python`, with or without a `[build-system]`, as a version read from
  a source file or from git tags is;
- a requirement in `dependencies` or `optional-dependencies` is one uv cannot
  read, such as `name @ ./folder`, or the dependencies are only in
  `[tool.poetry]`;
- a path dependency has no static metadata at all, such as one with only a
  `setup.py`.

Other `dynamic` fields, such as `readme`, are fine. So is a package whose
metadata `[[tool.uv.dependency-metadata]]` states, with its `name` and a
`version` (its own version where that is static, and the only entry for the
name where it is not): uv then builds nothing.

This holds on every uv version. uv's own choice varies, so it is not relied on.
`uv lock --no-build` with a `dynamic` version or dependencies and, for your
project and its workspace members, a `[build-system]`:

| uv | your project and workspace members | editable path dependency |
|---|---|---|
| before 0.11.14 | built | built |
| 0.11.14 to 0.12.19 | refused | refused |
| 0.12.20 and later (measured to 0.12.24) | built | refused |

On 0.12.24 such a build in a copy that lacks a file it reads can lock without
the dependency and say nothing.

**When a newer release is source-only and an older one has a wheel, uv takes
the older one and does not say that it passed over the newer.** An upgrade can
pass and leave a package where it was, or move it back to an older release.

Unset `UV_NO_BINARY`: a current uv will not take it beside `--binary`, whatever
its value, so every `upgrade-safe` fails.

This covers the resolution only. After both scans pass, `uv sync` still builds
the source packages it installs, and `upgrade` does with no scan at all.

## How the GuardDog verdict is decided

GuardDog exits 0 whether it found nothing, found something, or never managed
to scan the package. So the verdict is read from its report:

- **INCOMPLETE** when a rule did not run, or the report cannot be read. It
  never counts as a pass.
- **BLOCKED** when a risk is at high severity, or at a severity the wrapper
  does not know.
- **advisory** for low and medium risks: reported, not blocking.

A blocking finding is decided by a person, with `guarddog-review` and the
`waiver-review` skill. A waiver goes in `~/.cache/guarddog-cached/accepted.json`,
for one package version, one git commit or one other index's files. GuardDog's
full report for every completed scan is
kept in `~/.cache/guarddog-cached/reports/`, because the cache stores where a
rule fired, not what it matched. A package that does not pass is pointed at its
report, where there is one, and the line says so when the report is from another
scan than the one the verdict rests on, or from one that cannot be told.

## Dependencies that are not from PyPI

Every line `uv export` writes is accounted for. Only the project itself and its
workspace members, as `uv.lock` names them and where they lie inside the
repository, are left out without a word.

The export writes a path as it is, and drops some control characters, so a
folder's name can make its line read as another: `. ; d` as the project. A path
in `uv.lock` that would not come back from its line is reported from the lock
instead: one with a control character or a space other than the plain one, one
ending in a space or a backslash, or one with `;` after a space. Rename the
folder.

| In `uv.lock` | What happens |
|---|---|
| registry, PyPI's release | scanned as the PyPI release |
| registry, anything else | INCOMPLETE: not scanned, see [below](#whose-release-a-pin-is) |
| git | fetched at the locked commit, and the whole checkout scanned |
| URL archive, local archive | INCOMPLETE: not scanned |
| path outside the repository, or a directory that is not a member | INCOMPLETE: not scanned |
| a line that is none of these | INCOMPLETE: named |

### Whose release a pin is

GuardDog is given a name and a version and reads that release from PyPI,
whatever `uv.lock` takes them from. So each registry entry of the lock is
judged on its own, and is scanned only when it is PyPI's:

- its source is `registry = "https://pypi.org/simple"`, with or without a
  trailing slash, and nothing else; and
- it lists a file, and every `sdist` and wheel it lists has a URL of the form
  `https://files.pythonhosted.org/packages/<2 hex>/<2 hex>/<60 hex>/<filename>`,
  a filename of that package and version, and a `sha256`.

The file URLs count by themselves: uv installs from the URL the lock writes,
another project's file included, while `source` still says PyPI.

| Entry in `uv.lock` | Verdict | Waivable |
|---|---|---|
| PyPI, every file as above | scanned | per rule |
| PyPI, any other file, or no file | INCOMPLETE | no |
| another index, every file with a `sha256` | INCOMPLETE | yes, for that index and those hashes |
| another index, a file without one, or no file | INCOMPLETE | no |
| no source, an unknown kind, or two kinds | INCOMPLETE | no |

**With `--changed-since`**, a registry entry that cannot be waived is reported
even if `REF` has it unchanged. Another index's release is left out when `REF` has the
same key, so only a full `scan` reports it. A PyPI release is left out when one
entry of `REF`, of that name and version and itself PyPI's release by the rule
above, lists every file it lists now, by filename and hash. So an entry that
`REF` had and the gate refused is scanned once it is repaired. A `REF` whose
lock has no `package` list, as uv writes for a workspace root with no members,
pins nothing.

The entries of the lock are judged, not only the export's lines, so one name and
version locked from two indexes is one scan and one INCOMPLETE. A pin of the
export with no registry entry is INCOMPLETE too.

For a PyPI entry with a file that is not PyPI's, find out how it got into the
lock. `uv lock --upgrade-package <name>` or `uv lock --upgrade` then lists
PyPI's files; a plain `uv lock` keeps the entry. A file that is PyPI's own,
under a name the rule refuses (an old `.tar.bz2` sdist, say, or a name longer
than 255 characters), stays refused.

An entry with no file may be uv's own doing: it writes one when a marker rules
out every wheel of a release that has no sdist. Upgrading changes nothing then,
and the way past the gate is to change the dependency or its marker.

**What this does not prove.** The check reads the lock and asks PyPI nothing. It
shows that the lock points at PyPI's file host, under a filename for that name
and version. It does not show that PyPI lists that file, with that hash, for
this release today, or that the file was uploaded under this project, which
rests on PyPI's own check of filenames at upload. A wrong hash on a genuine URL
passes the gate and fails the install.

**What it costs in CI.** A mirror or proxy of PyPI and the PyTorch index are
other indexes. A waiver written on a laptop does not reach CI, so a pull request
that adds or changes a package from one fails, and so does every full scan, the
daily one included. Where an index gives no `sha256` for some file, that package
cannot be waived at all.

`guarddog-cached` on a requirements file alone cannot see any of this: it judges
every `name==version` as PyPI's release, and says that it did not check.

**The dependencies of every extra, workspace member and dependency group are
scanned**: the export is `uv export --all-groups --all-extras --all-packages`. A
lock with conflicting workspace members cannot be exported that way, so the
gate fails on it with uv's message.

**A registry package the export leaves out fails the gate.** Every one in
`uv.lock`, name and version, has to be among the pins in the export. If one is
not, the command exits 1, names each missing `name==version` and scans nothing,
with `--changed-since` too. There is no waiver or flag for this. Two causes are
known:

- `UV_NO_DEV` or `UV_NO_GROUP` is set, which leaves groups out even with
  `--all-groups`. Unset it.
- Nothing in the lock depends on the package, after a bad merge or a hand edit.
  Delete the `[[package]]` entry with that name and version from `uv.lock`.
  `uv lock --check` accepts a lock with such an entry and plain `uv lock` keeps
  it. `uv lock --upgrade-package <name>` is not for this: it can upgrade a
  version of that name that you use.

The check is for registry packages only: a git, URL or path source that the
export left out is not noticed.

**A git source** is fetched over https or ssh only, at exactly the locked
commit: no branch or tag is resolved. Nothing in it is built, installed or
imported, nothing can prompt, and GuardDog runs on it inside its sandbox. Your
git and ssh configuration serves the fetch as it serves uv, except that hooks
and LFS are off. The content filters of your git configuration are applied, with
git running outside the checkout: one that depends on other files, or that fails,
can give another result than where uv checks the source out. git never works in a
folder that holds the commit, so nothing it looks up by a relative path is looked
up there, and it is given the absolute entries of `PATH`. PyPI's metadata rules (`typosquatting`, `metadata_mismatch`
and others) need a PyPI release, so they do not run, and every run says so: a
git scan is not a full scan.

A commit with a path the scanner cannot open (too long once it is under the
temporary directory) or more than 200 folders deep is not checked out or
scanned at all: GuardDog would pass over the file without saying so.

Nor is a commit of more than 100,000 files and folders, or whose files add up
to more than 2 GiB (2,147,483,648 bytes) as git lists them. A few git objects
can name any number of files, so the listing is read as git prints it, and git
is stopped at the first one too many. These are GuardDog's own limits for an
archive it unpacks. Only the code sets them, so a real dependency over one
stays blocked until the limit is raised there.

A third limit is on the listing itself: 1 GiB (1,073,741,824 bytes). A folder's
name is printed again in every path under it, so a few objects with long names
make a listing of any length while staying within both limits above. 100,000
paths that can each be opened are listed in less than half of it.

The limits do not cover everything:

- The sizes are as listed. `.gitattributes` can make a file far larger as it
  is written, so a checkout can take more than 2 GiB of disk.
- What a server sends to be fetched is limited only by git's time limit.
- `upgrade-safe` resolves with uv before the gate reads the commit, and
  `uv lock` checks it out into uv's cache, so these limits do not protect that
  step. They do protect `scan` and `verify` on a lock already committed.

A submodule, a Git LFS pointer and a symbolic link that leads out of the
checkout are content that is not there to read. Each makes the source
INCOMPLETE, and the rest of the checkout is still scanned and judged. Links
that lead out are removed before the scan.

**Identity and waivers.** A version is not an identity for anything but a
PyPI release: it can stay the same while a commit moves. These are the keys in
`accepted.json`, the cache and `--changed-since`, which compares the files of a
PyPI release as well, by name and hash:

| Source | Key |
|---|---|
| PyPI release | `name==version` |
| another index | `name==version @ registry+<index>#files-sha256=<digest>` |
| git | `name @ git+https://host/path@<commit>`, plus `#subdirectory=<dir>` |
| URL archive | `name @ https://host/path/file#sha256=<hash from uv.lock>` |
| local archive | `name @ path:<path as in uv.lock>#sha256=<hash from uv.lock>` |
| local directory | `name @ path:<path as in uv.lock>` |

The user name, password or token before a URL's host is never part of a key, or
shown. Neither is a query, apart from a git source's `subdirectory`. A path is
kept as it is: a token written into one (`https://dl.example/<token>/simple/`)
is in the key and is printed. An index with no `://` or leading `//` is read as
a path, so `name@host/simple` is kept and printed too; with a password there it
is not shown.

`<index>` is the index as in `uv.lock`: a URL without its user information,
query or fragment, its host in lower case and with no trailing slash, a local
index's path as written. `<digest>` is the SHA-256 of the entry's distinct
hashes (`sha256:<hex>`), sorted, each followed by a newline, so any change to
that set of hashes needs a new waiver.
The run prints the key, and each file with its hash.
A directory has no hash, so its waiver covers the path and not what is in it,
and the key's path is relative: it accepts the same path in every repository on
this machine
([#32](https://github.com/bgunyel/supply-chain-guards/issues/32)).

**Which of these can be waived.** A waiver names the rule. A single GuardDog
rule that failed in a scan of a checkout that did finish is waived by its name,
as for a package. Where a waiver accepts
that something is not scanned, every run still names it, and the summary counts
it as `accepted unscanned`, not as clean.

| Rule | Cause | Waivable |
|---|---|---|
| `source-unreadable` | an archive, a path that is not the repository's own, or a release from another index with a `sha256` on every file | yes |
| `git-access-refused` | access refused, or the repository is private or does not exist | yes |
| `git-submodule`, `git-lfs`, `git-outward-link` | content the checkout does not hold | yes |
| `git-fetch-failed` | timeout, network, a commit the server does not have, anything else | no: run it again |
| `git-scan-incomplete` | GuardDog ran out of time on the checkout, or failed, or the checkout could not be removed | no: run it again, with a longer `--scan-timeout` if need be |
| `git-path-unreachable` | a path too long or too deep for the scanner | no |
| `git-too-large` | a commit over 100,000 files and folders, over 2 GiB as listed, or with a listing over 1 GiB | no |
| `git-source-refused` | not https or ssh, or not a full commit hash | no |
| `source-unidentified` | no hash in `uv.lock` for an archive or another index's file, no lock to say what a path is, a path the export cannot carry, or a registry entry that is neither PyPI's release nor another index's | no |
| `line-not-understood` | not a line the gate understands | no |

`guarddog-cached` on a requirements file takes `--lock uv.lock`. Without it,
it cannot tell the project's own lines from any other path, and reports every
local line, nor which index a pin comes from.

The CI workflow holds no credential for your repositories, so a private git
dependency is `git-access-refused` there.

## Check it in CI

```yaml
jobs:
  supply-chain:
    uses: bgunyel/supply-chain-guards/.github/workflows/supply-chain.yml@supply-chain-guards--v0.3.0
```

OSV reads the whole lock on every run. GuardDog reads, on a pull request,
only what it adds or moves (CI starts with no cache, and a scan can
take minutes per package), and on other events the whole lock. The check is
named `supply-chain`. A waiver written on a laptop does not reach CI, so a
finding waived there still fails the check.

[Accepted advisories](#accepting-an-advisory) do reach CI, being committed. On a
pull request, each entry in use is marked as added, changed or unchanged against
the base branch, so that a reviewer sees what the pull request accepts
(`audit --changed-since REF`). The mark changes no verdict. With no file on the
base branch every entry is added, and if the base branch's file is malformed the
output says that they cannot be compared.

**After moving from 0.1.x, run one full `supply-chain-guards scan`.** Those
releases did not scan what was locked only for an extra or a workspace member.
Such a package already on the base branch is not new to a pull request, so no
pull request check reads it.

### Every day on main, too

A pull request checks the lock only when there is one. An advisory published
against a package already on `main` shows up nowhere until the next pull
request, which then fails for something it did not touch. A scheduled run
finds it within a day, reading the whole lock in both tiers, and fails on its
own, with the email GitHub sends for a failed workflow:

```yaml
on:
  schedule:
    - cron: "17 4 * * *"   # every day at 04:17 UTC
  workflow_dispatch:       # and by hand, from the Actions tab

jobs:
  supply-chain:
    uses: bgunyel/supply-chain-guards/.github/workflows/supply-chain.yml@supply-chain-guards--v0.3.0
```

The run finds; fixing is `supply-chain-guards upgrade-safe` on the next
branch, and the pull request check keeps the lock from landing on `main`
until then. GuardDog scans every package from an empty cache, from seconds
to minutes each, within the job's 60 minutes: for a large lock, run it weekly
(`"17 4 * * 1"`). GitHub turns a scheduled workflow off after 60 days without
activity in a public repository, says so by email, and one click turns it on
again. This repository runs its own lock this way
(`.github/workflows/scheduled.yml`).

## The Claude Code plugin

In the repository, commit this to `.claude/settings.json`:

```json
{
  "extraKnownMarketplaces": {
    "supply-chain-guards": {
      "source": { "source": "github", "repo": "bgunyel/supply-chain-guards" }
    },
    "agent-guards": {
      "source": { "source": "github", "repo": "bgunyel/agent-guards" }
    }
  },
  "enabledPlugins": {
    "supply-chain-guards@supply-chain-guards": true
  }
}
```

Then, once per clone, after accepting the folder's trust dialog:

```bash
claude plugin install supply-chain-guards@supply-chain-guards --scope project
```

It depends on agent-guards `>=0.2 <0.4`, which the install brings with it and
adds to `enabledPlugins`. **Both marketplaces have to be declared.** Without
agent-guards', the install still reports success, warns that the dependency
was not installed, and leaves supply-chain-guards unable to load.

**If agent-guards' marketplace was added before, update it first.** The
install takes the dependency from the copy already on disk without fetching
it. A copy older than agent-guards 0.2 gives agent-guards 0.1.0, and the
install still reports success, but supply-chain-guards does not load:
`claude plugin list` shows it failed, with `Requires "agent-guards@agent-guards"
>=0.2 <0.4, installed 0.1.0`. Update that copy and install again:

```bash
claude plugin marketplace update agent-guards
claude plugin install supply-chain-guards@supply-chain-guards --scope project
```

Where no trust dialog is ever shown (a scripted or headless setup), register
both marketplaces first, then install:

```bash
claude plugin marketplace add bgunyel/supply-chain-guards --scope project
claude plugin marketplace add bgunyel/agent-guards --scope project
claude plugin install supply-chain-guards@supply-chain-guards --scope project
```

Configure agent-guards as its README says.

## Versions

Every release is tagged `supply-chain-guards--vx.y.z`, and the version in
`pyproject.toml` and `.claude-plugin/plugin.json` is one number. Each release
raises exactly one part: `z` when nothing that works can stop working, `y`
when something may, and `x` stays 0 until the first stable release. A pull
request into main runs agent-guards' version check, which fails unless both
files agree and the version is one step above the latest tag.

## How it is tested

2720 tests, run against fake `guarddog`, `uv` and `osv-scanner` executables,
and the real `git` fetching from repositories on the same machine, with no
network beyond the machine and no access to the real cache. The 70 that depend
on what uv does, when told to build nothing and when run in the private copy,
run the real `uv`, with a cache and settings of their own. Those that tell which
Python uv takes need two minor versions of Python on the machine, and are
skipped, saying so, where there is one. A mutation check plants 1054
known defects in the code and the workflow, one at a time, and requires the
tests to catch each one: to run, and to fail. Both run on every push to a
`dev-NN` branch and every pull request into one or into main, and the gate
itself runs on this repository's own lock. In CI the suite is one job and the
mutation check a matrix of jobs that run side by side, each planting its own
share of the defects (`scripts/mutate.py --share INDEX/TOTAL`; without a share
it plants them all). A last job, `tests`, passes only when the suite and every
share did.

## Requirements

Linux (macOS has not been tested), Python 3.13 or later, uv 0.5.4 or later, git,
GuardDog and osv-scanner. `upgrade-safe` needs uv 0.5.8 or later: an earlier
one, told to build nothing, can refuse your own project, and the upgrade fails.
A lock with conflicting extras or dependency groups
needs uv 0.8.7 or later; an earlier one fails to export it, and the gate fails.
With conflicting dependency groups, `upgrade-safe` and `upgrade` still fail at
`uv sync --all-groups`, which uv refuses
([#36](https://github.com/bgunyel/supply-chain-guards/issues/36)).
The tests also need `openssl`.
