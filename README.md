# supply-chain-guards

A supply-chain gate for Python repositories that lock their dependencies with
uv. Before a dependency upgrade is adopted, every package in the candidate
`uv.lock` is checked against known advisories ([OSV](https://osv.dev)) and
read by [GuardDog](https://github.com/DataDog/guarddog)'s static analysis;
the upgrade is kept only if both pass, and `uv.lock` is restored otherwise.

GuardDog results are cached machine-wide, keyed on the package, its version
and the GuardDog version, so a package scanned for one repository is not
scanned again for the next.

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
uv tool install git+https://github.com/bgunyel/supply-chain-guards@supply-chain-guards--v0.1.3
uv tool install guarddog
brew install osv-scanner   # or a release binary from github.com/google/osv-scanner
```

It is installed as a tool, not added to a project, so it stays out of every
project's `uv.lock`: the scanner is not a dependency of the code it vets.

## Use it

In the root of a repository with a `uv.lock`:

| Command | What it does |
|---|---|
| `supply-chain-guards audit` | OSV/GHSA advisories against the committed `uv.lock` |
| `supply-chain-guards scan` | GuardDog on every package in `uv.lock`, through the cache |
| `supply-chain-guards verify` | `audit`, then `scan` |
| `supply-chain-guards upgrade-safe` | Resolve an upgrade, run both scans on the candidate, adopt it only if both pass |
| `supply-chain-guards upgrade` | Upgrade to releases older than 7 days, with no scan |

`scan`, `verify` and `upgrade-safe` take `--time-budget SECONDS`, which stops
starting new GuardDog scans after that long and exits 75 (unfinished is not
a pass: run it again, and the cache carries it on), and `--scan-timeout
SECONDS` for one scan. `scan --changed-since REF` scans only the packages
`uv.lock` did not pin at `REF`.

Exit codes: 0 passed; 1 the gate failed; 2 the command cannot run here; 75
unfinished; 130 interrupted; 143 terminated. Every ending of `upgrade-safe`
except a pass leaves `uv.lock` as it was.

A repository's Makefile can keep its targets as thin wrappers:

```make
audit:        ; supply-chain-guards audit
scan:         ; supply-chain-guards scan
verify:       ; supply-chain-guards verify
upgrade-safe: ; supply-chain-guards upgrade-safe
```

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
for one package version. GuardDog's full report for every completed scan is
kept in `~/.cache/guarddog-cached/reports/`, because the cache stores where a
rule fired, not what it matched.

## Check it in CI

```yaml
jobs:
  supply-chain:
    uses: bgunyel/supply-chain-guards/.github/workflows/supply-chain.yml@supply-chain-guards--v0.1.3
```

OSV reads the whole lock on every run. GuardDog reads, on a pull request,
only the packages it adds or moves (CI starts with no cache, and a scan can
take minutes per package), and on other events the whole lock. The check is
named `supply-chain`. A waiver written on a laptop does not reach CI, so a
finding waived there still fails the check.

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
    uses: bgunyel/supply-chain-guards/.github/workflows/supply-chain.yml@supply-chain-guards--v0.1.3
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

It depends on agent-guards `^0.2`, which the install brings with it and adds
to `enabledPlugins`. **Both marketplaces have to be declared.** Without
agent-guards', the install still reports success, warns that the dependency
was not installed, and leaves supply-chain-guards unable to load.

**If agent-guards' marketplace was added before, update it first.** The
install takes the dependency from the copy already on disk without fetching
it. A copy older than agent-guards 0.2 gives agent-guards 0.1.0, and the
install still reports success, but supply-chain-guards does not load:
`claude plugin list` shows it failed, with `Requires "agent-guards@agent-guards"
^0.2, installed 0.1.0`. Update that copy and install again:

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

464 tests, run against fake `guarddog`, `uv` and `osv-scanner` executables,
with no network and no access to the real cache. A mutation check plants 202
known defects in the code, one at a time, and requires the tests to catch
each one: to run, and to fail. Both run on every push to a `dev-NN` branch, and the gate itself
runs on this repository's own lock.

## Requirements

Linux (macOS has not been tested), Python 3.13 or later, uv, GuardDog and
osv-scanner.
