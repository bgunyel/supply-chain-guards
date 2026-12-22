"""Fixtures shared by the tests: an isolated cache and fake external tools.

Nothing here touches the network or the real machine-wide cache. Every test
gets its own XDG_CACHE_HOME, and `guarddog`, `osv-scanner` and `uv` are
replaced on PATH by small scripts that do what a test's plan tells them to
and log every call, so a test can assert what was run as well as what came
out.
"""
from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

#: Exits that all mean "failed": what a tool returns for a finding, for a wrong
#: call or an error of its own, and -9, which is `subprocess`'s way of saying
#: that it was killed (by the kernel, when memory runs out).
FAILURES = (1, 2, 127, -9)

#: What a report's `risks` can hold that is not a risk.
NOT_RISKS = ("threat-x", None, ["x"], 1)

# Shared by both fakes: a negative exit is a death by that signal, as it is in
# `subprocess`.
LEAVE = """\
import os, sys
def leave(code):
    sys.stdout.flush()
    if code < 0:
        os.kill(os.getpid(), -code)
    sys.exit(code)
"""

FAKE_GUARDDOG = LEAVE + """\
import json, time
plan = json.load(open(os.environ["FAKE_GUARDDOG_PLAN"]))
args = sys.argv[1:]
with open(os.environ["FAKE_GUARDDOG_LOG"], "a") as log:
    log.write(json.dumps(args) + "\\n")
if args == ["--version"]:
    # As the real one can: a line on stderr beside the answer on stdout.
    print("WARNING: not the answer", file=sys.stderr)
    time.sleep(plan.get("version_sleep", 0))
    print(plan.get("version", "2.9.0"))
    leave(plan.get("version_exit", 0))
name, version = args[2], args[4]
item = plan["scans"].get(f"{name}=={version}")
if item is None:
    print(json.dumps({"package": name, "issues": 0,
                      "errors": {"fetch": f"no release {version}"}}))
    sys.exit(0)
time.sleep(item.get("sleep", 0))
if "raw" in item:
    sys.stdout.write(item["raw"])
    sys.stderr.write(item["stderr"])
else:
    print("WARNING: not the report", file=sys.stderr)
    print(json.dumps(item["report"]))
leave(item.get("exit", 0))
"""

# A generic stand-in for `uv` and `osv-scanner`: it logs its arguments, the
# working directory's uv.lock and the file that --lockfile names, then does what
# the plan says for the first plan key that prefixes its arguments.
FAKE_TOOL = LEAVE + """\
import json, shutil
tool = os.path.basename(sys.argv[0])
args = sys.argv[1:]
lock = os.path.join(os.getcwd(), "uv.lock")
named = next((a.split("=", 1)[1] for a in args if a.startswith("--lockfile=")), None)
with open(os.environ["FAKE_TOOL_LOG"], "a") as log:
    log.write(json.dumps({"tool": tool, "args": args,
                          "lock": open(lock).read() if os.path.exists(lock) else None,
                          "lockfile": open(named).read() if named else None}) + "\\n")
plan = json.load(open(os.environ["FAKE_TOOL_PLAN"])).get(tool, {})
for prefix, action in plan.items():
    if " ".join(args).startswith(prefix):
        if "write_lock" in action:
            open(lock, "w").write(action["write_lock"])
        if "write_output" in action:
            out = args[args.index("-o") + 1]
            os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
            open(out, "w").write(action["write_output"])
        if "stdout" in action:
            sys.stdout.write(action["stdout"])
        leave(action.get("exit", 0))
sys.exit(0)
"""


def _script(path: Path, body: str) -> None:
    path.write_text(f"#!{sys.executable}\n{body}")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path, monkeypatch):
    """Every test gets its own machine-wide cache directory."""
    cache_home = tmp_path / "xdg-cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    return cache_home / "guarddog-cached"


class FakeGuardDog:
    """A `guarddog` on PATH that answers from a plan and logs its calls."""

    def __init__(self, root: Path, monkeypatch):
        self.bin = root / "bin"
        self.bin.mkdir(exist_ok=True)
        self.plan_path = root / "guarddog-plan.json"
        self.log_path = root / "guarddog-log.jsonl"
        self.plan = {"version": "2.9.0", "scans": {}}
        self._save()
        _script(self.bin / "guarddog", FAKE_GUARDDOG)
        monkeypatch.setenv("FAKE_GUARDDOG_PLAN", str(self.plan_path))
        monkeypatch.setenv("FAKE_GUARDDOG_LOG", str(self.log_path))
        monkeypatch.setenv("PATH", f"{self.bin}{os.pathsep}{os.environ['PATH']}")

    def _save(self) -> None:
        self.plan_path.write_text(json.dumps(self.plan))

    def version(self, version: str, *, exit: int = 0, sleep: float = 0) -> None:
        """What `--version` prints, how it exits and how long it takes.

        Keep `sleep` finite and short: the mutation check removes the timeout
        that cuts it off, and the suite still has to end.
        """
        self.plan.update(version=version, version_exit=exit, version_sleep=sleep)
        self._save()

    def answer(self, name: str, version: str, report: dict | None = None, *,
               raw: str | None = None, stderr: str = "", exit: int = 0,
               sleep: float = 0) -> None:
        """What a scan of one pin does: print `report`, or `raw` with `stderr`."""
        item: dict = {"exit": exit, "sleep": sleep}
        if raw is not None:
            item["raw"] = raw
            item["stderr"] = stderr
        else:
            item["report"] = report
        self.plan["scans"][f"{name}=={version}"] = item
        self._save()

    def scans(self) -> list[str]:
        """`name==version` for every scan run so far, in order."""
        if not self.log_path.exists():
            return []
        calls = [json.loads(line) for line in self.log_path.read_text().splitlines()]
        return [f"{c[2]}=={c[4]}" for c in calls if c[:2] == ["pypi", "scan"]]


@pytest.fixture
def guarddog(tmp_path, monkeypatch):
    return FakeGuardDog(tmp_path, monkeypatch)


class FakeTools:
    """`uv` and `osv-scanner` on PATH, answering from a plan, logging calls."""

    def __init__(self, root: Path, bin_dir: Path, monkeypatch):
        self.plan_path = root / "tool-plan.json"
        self.log_path = root / "tool-log.jsonl"
        self.plan: dict = {"uv": {}, "osv-scanner": {}}
        self._save()
        for tool in ("uv", "osv-scanner"):
            _script(bin_dir / tool, FAKE_TOOL)
        monkeypatch.setenv("FAKE_TOOL_PLAN", str(self.plan_path))
        monkeypatch.setenv("FAKE_TOOL_LOG", str(self.log_path))

    def _save(self) -> None:
        self.plan_path.write_text(json.dumps(self.plan))

    def on(self, tool: str, prefix: str, **action) -> None:
        self.plan[tool][prefix] = action
        self._save()

    def calls(self, tool: str | None = None) -> list[dict]:
        if not self.log_path.exists():
            return []
        calls = [json.loads(line) for line in self.log_path.read_text().splitlines()]
        return [c for c in calls if tool is None or c["tool"] == tool]


@pytest.fixture
def tools(tmp_path, guarddog, monkeypatch):
    return FakeTools(tmp_path, guarddog.bin, monkeypatch)


def clean_report(name: str, **extra) -> dict:
    report = {"package": name, "issues": 0, "errors": {}, "results": {}, "risks": [],
              "risk_score": {"score": 0, "label": "no_risks_detected"}}
    report.update(extra)
    return report


def risk(severity: str = "high", rule: str = "threat-network-exfiltration",
         name: str = "risk.network.outbound", location: str = "pkg/net.py:12") -> dict:
    return {"name": name, "category": "network", "severity": severity,
            "mitre_tactics": ["exfiltration"], "threat_rule": rule,
            "threat_description": "sends data out", "threat_location": location,
            "file_path": location.split(":")[0], "threat_code": "requests.post(url, data)"}
