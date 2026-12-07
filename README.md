# supply-chain-guards

A supply-chain gate for Python repositories that lock their dependencies with
uv. Every locked package is checked against known advisories (OSV) and read
by GuardDog's static analysis before an upgrade is adopted; a GuardDog
result is cached machine-wide, so a package version scanned for one
repository is not scanned again for the next.

It ships as a command-line tool, `supply-chain-guards`, and as a Claude Code
plugin with the `waiver-review` skill, which depends on
[agent-guards](https://github.com/bgunyel/agent-guards).
