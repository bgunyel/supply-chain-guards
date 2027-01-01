"""Fixtures shared by the tests: an isolated cache and fake external tools.

Nothing here touches the network or the real machine-wide cache. Every test
gets its own XDG_CACHE_HOME and reads no git configuration of the machine's,
a test that runs a `guarddog`, `osv-scanner`, `uv` or `ssh` it did not fake or
ask for fails, whether or not the machine has one, and the first three are
replaced on PATH by small scripts that do what a test's plan tells them to and
log every call, so a test can assert what was run as well as what came out.
`git` is the real one: a git server is a directory of bare repositories behind
a fake `ssh`. In test_cli_build.py and test_private_copy_uv.py `uv` is the real
one too, put ahead of the fake by the test that asks for it.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import zipfile
from contextlib import contextmanager
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from packaging.utils import canonicalize_name

from supply_chain_guards import cli, gitsource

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
if args[3] == "--version":
    name, version = args[2], args[4]
    item = plan["scans"].get(f"{name}=={version}")
    missing = f"no release {version}"
else:
    # A directory: note what is in it, then answer for the one folder at its top.
    name, files = args[2], {}
    for folder, folders, names in os.walk(name):
        for entry in [*folders, *names]:
            path = os.path.join(folder, entry)
            relative = os.path.relpath(path, name)
            if os.path.islink(path):
                files[relative] = "-> " + os.readlink(path)
            elif os.path.isfile(path):
                files[relative] = open(path, errors="replace").read()
    [top] = os.listdir(name)
    with open(os.environ["FAKE_GUARDDOG_LOG"] + ".trees", "a") as log:
        log.write(json.dumps({"args": args, "top": top, "files": files}) + "\\n")
    item = plan["scans"].get(top)
    missing = f"nothing planned for {top}"
if item is None:
    print(json.dumps({"package": name, "issues": 0, "errors": {"fetch": missing}}))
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

# A generic stand-in for `uv` and `osv-scanner`: it logs its arguments, where it
# ran, the uv.lock it works on, the file that --lockfile names and the variables
# that say where uv works, then does what the plan says for the first plan key
# that prefixes its arguments. `--color` and `--project` are logged apart from
# the arguments, and the lock is the project's, as with uv.
FAKE_TOOL = LEAVE + """\
import json, shutil, time
tool = os.path.basename(sys.argv[0])
args = sys.argv[1:]
where = {}
while args[:1] and args[0] in ("--color", "--directory", "--project"):
    where[args[0][2:]], args = args[1], args[2:]
lock = os.path.join(where.get("project") or os.getcwd(), "uv.lock")
# As osv-scanner reads it: nothing before a first colon means the rest is the path.
named = next((a.split("=", 1)[1].removeprefix(":") for a in args
              if a.startswith("--lockfile=")), None)
with open(os.environ["FAKE_TOOL_LOG"], "a") as log:
    env = {name: os.environ.get(name) for name in
           ("UV_PROJECT", "UV_WORKING_DIR", "UV_PYTHON", "VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT",
            "PROJECT_ROOT")}
    log.write(json.dumps({"tool": tool, "args": args, "cwd": os.getcwd(), "env": env, **where,
                          "lock": open(lock, errors="replace").read() if os.path.exists(lock) else None,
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
            # "{project}" stands for the folder asked about: uv prints whole paths.
            sys.stdout.write(action["stdout"].replace("{project}", os.path.dirname(lock)))
        if "stderr" in action:
            sys.stderr.write(action["stderr"])
        time.sleep(action.get("sleep", 0))
        if "write_late" in action:  # as a uv that goes on after its caller has gone
            marker, content = action["write_late"]
            try:
                open(lock, "w").write(content)
            finally:
                open(marker, "w").write("done")
        leave(action.get("exit", 0))
sys.exit(0)
"""


def _script(path: Path, body: str) -> None:
    path.write_text(f"#!{sys.executable}\n{body}")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


#: What a test may only meet as a fake: a machine may have its own, or none.
GUARDED = ("guarddog", "osv-scanner", "uv", "ssh")


@pytest.fixture(scope="session")
def guard_bin(tmp_path_factory):
    """Stand-ins that say they were run."""
    root = tmp_path_factory.mktemp("guard")
    for name in GUARDED:
        path = root / name
        path.write_text(f'#!/bin/sh\necho {name} >> "$UNFAKED_LOG"\nexit 97\n')
        path.chmod(0o755)
    return root


@pytest.fixture(autouse=True)
def unfaked(guard_bin, tmp_path, monkeypatch):
    """Put the stand-ins ahead of the machine's tools, and fail if one was run.

    Autouse, so it comes before the fixtures that put their fakes ahead of it.
    """
    log = tmp_path / "unfaked.log"
    monkeypatch.setenv("UNFAKED_LOG", str(log))
    monkeypatch.setenv("PATH", f"{guard_bin}{os.pathsep}{os.environ['PATH']}")
    yield log
    assert not log.exists(), f"ran the real thing, not a fake: {log.read_text()}"


@contextmanager
def within(seconds: int):
    """Fail if the block is still running after `seconds`, rather than wait."""
    def late(*_):
        raise AssertionError(f"still running after {seconds}s")
    previous = signal.signal(signal.SIGALRM, late)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path, monkeypatch):
    """Every test gets its own machine-wide cache directory."""
    cache_home = tmp_path / "xdg-cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    return cache_home / "guarddog-cached"


@pytest.fixture
def temporary(tmp_path, monkeypatch) -> Path:
    """The temporary directory of the run, to see what is left in it."""
    folder = tmp_path / "temporary"
    folder.mkdir()
    monkeypatch.setenv("TMPDIR", str(folder))
    monkeypatch.setattr(tempfile, "tempdir", None)
    return folder


def logged(log: Path) -> list:
    """What a fake has logged, one entry to a line.

    Tests read while a fake is writing, so a line that has not ended yet is left
    out: it is there at the next look.
    """
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().split("\n")[:-1]]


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
        self._plan(f"{name}=={version}", report, raw, stderr, exit, sleep)

    def answer_tree(self, name: str, commit: str, report: dict | None = None, *,
                    raw: str | None = None, stderr: str = "", exit: int = 0,
                    sleep: float = 0) -> None:
        """The same for the scan of a git source's checkout."""
        self._plan(f"{name}-{commit[:12]}", report, raw, stderr, exit, sleep)

    def _plan(self, scan: str, report, raw, stderr, exit, sleep) -> None:
        item: dict = {"exit": exit, "sleep": sleep}
        if raw is not None:
            item["raw"] = raw
            item["stderr"] = stderr
        else:
            item["report"] = report
        self.plan["scans"][scan] = item
        self._save()

    def scans(self) -> list[str]:
        """`name==version` for every scan run so far, in order."""
        calls = logged(self.log_path)
        return [f"{c[2]}=={c[4]}" for c in calls
                if c[:2] == ["pypi", "scan"] and c[3] == "--version"]

    def trees(self) -> list[dict]:
        """Every directory scanned: its arguments, top folder and files."""
        return logged(Path(f"{self.log_path}.trees"))


FAKE_SSH = """\
import json, os, shlex, sys, time
here = os.path.dirname(os.path.abspath(__file__))
plan = json.load(open(os.path.join(here, "plan.json")))
with open(os.path.join(here, "log.jsonl"), "a") as log:
    log.write(json.dumps({"args": sys.argv[1:], "env": dict(os.environ), "pid": os.getpid()}) + "\\n")
time.sleep(plan.get("sleep", 0))
if "stderr" in plan:
    sys.stderr.write(plan["stderr"])
    sys.exit(128)
command, path = shlex.split(sys.argv[-1])
os.execvp(command, [command, os.path.join(plan["repositories"], path.lstrip("/"))])
"""


@pytest.fixture(autouse=True)
def isolated_git(tmp_path, monkeypatch):
    """No test reads the machine's git configuration, keys or helpers.

    Nor, run from inside a git hook, writes to the repository it is run for.
    """
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    # git reads ignore and attributes files that no configuration names.
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setenv("GIT_ATTR_NOSYSTEM", "1")
    for variable in (*gitsource._REPOSITORY_VARIABLES, "GIT_CONFIG_PARAMETERS",
                     "GIT_CONFIG_COUNT", "GIT_SSH", "GIT_SSH_COMMAND"):
        monkeypatch.delenv(variable, raising=False)


def git_in(directory: Path, *args: str, data: str | None = None) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main",
         *args], cwd=directory, input=data, check=True, capture_output=True,
        text=True).stdout.strip()


class GitServer:
    """Repositories reached as `ssh://git@example.test/<name>.git`."""

    host = "ssh://git@example.test"

    def __init__(self, root: Path, monkeypatch):
        self.repositories = root / "repositories"
        self.work = root / "work"
        self.bin = root / "ssh"
        for directory in (self.repositories, self.work, self.bin):
            directory.mkdir(parents=True)
        _script(self.bin / "ssh", FAKE_SSH)
        monkeypatch.setenv("GIT_SSH_COMMAND", str(self.bin / "ssh"))
        self.answer()

    def answer(self, **plan) -> None:
        """Serve, after `sleep` seconds; or fail, printing `stderr`."""
        plan["repositories"] = str(self.repositories)
        (self.bin / "plan.json").write_text(json.dumps(plan))

    def url(self, name: str) -> str:
        return f"{self.host}/{name}.git"

    def commit(self, name: str, files: dict[str, str], *, links: dict[str, str] | None = None,
               gitlinks: tuple[str, ...] = ()) -> str:
        """Commit these to the repository `name`, and return the commit."""
        work = self.work / name
        if not work.exists():
            work.mkdir()
            git_in(work, "init", "-q")
        for path, content in files.items():
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).write_text(content)
        for path, target in (links or {}).items():
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).symlink_to(target)
        git_in(work, "add", "-A")
        for path in gitlinks:
            git_in(work, "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},{path}")
        git_in(work, "commit", "-q", "--allow-empty", "-m", "c")
        self.publish(name)
        return git_in(work, "rev-parse", "HEAD")

    def publish(self, name: str) -> None:
        bare = self.repositories / f"{name}.git"
        if not bare.exists():
            git_in(self.repositories, "init", "-q", "--bare", str(bare))
        git_in(self.work / name, "push", "-q", "--force", "--tags", str(bare), "HEAD:main")

    def fetches(self) -> list[dict]:
        return logged(self.bin / "log.jsonl")


@pytest.fixture
def server(tmp_path, monkeypatch):
    return GitServer(tmp_path / "git-server", monkeypatch)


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
        return [c for c in logged(self.log_path) if tool is None or c["tool"] == tool]


@pytest.fixture
def tools(tmp_path, guarddog, monkeypatch):
    return FakeTools(tmp_path, guarddog.bin, monkeypatch)


#: Found while the module is imported: each test puts a stand-in for `uv` ahead
#: of it on PATH.
REAL_UV = shutil.which("uv")


@pytest.fixture
def real_uv(tmp_path, tools, monkeypatch) -> str:
    """The real `uv` on PATH ahead of the fake, reading nothing of this machine's.

    No settings, cache, index or download of the machine's: the interpreters it
    has are the one thing left to find, where CI installs them included. They are
    never to be written to, which a sync could: see `own_environment_only`.
    """
    assert REAL_UV, "this test needs uv on PATH"
    for variable in [name for name in os.environ if name.startswith("UV_")]:
        if variable != "UV_PYTHON_INSTALL_DIR":
            monkeypatch.delenv(variable)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    # XDG_CONFIG_HOME, where a user's uv.toml is, is already the test's own.
    monkeypatch.setenv("UV_NO_SYSTEM_CONFIG", "1")
    monkeypatch.setenv("UV_CACHE_DIR", str(tmp_path / "uv-cache"))
    monkeypatch.setenv("UV_PYTHON_DOWNLOADS", "never")
    uv_bin = tmp_path / "real-uv"
    uv_bin.mkdir()
    (uv_bin / "uv").symlink_to(REAL_UV)
    monkeypatch.setenv("PATH", f"{uv_bin}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(cli, "run", own_environment_only(cli.run, tmp_path))
    return REAL_UV


def own_environment_only(run, root: Path):
    """`run`, but no `uv sync` except into a virtual environment under `root`.

    A sync takes a folder with an interpreter and no pyvenv.cfg for that
    interpreter's own installation, and uninstalls from it what the lock does
    not name: from the machine's Python, when a test makes such a folder.
    """
    def guarded(*argv: str, **kwargs):
        if argv[:2] == ("uv", "sync"):
            chosen = Path(os.environ.get("UV_PROJECT_ENVIRONMENT") or ".venv").resolve()
            assert chosen.is_relative_to(root.resolve()) and (
                not chosen.exists() or (chosen / "pyvenv.cfg").is_file()), (
                f"this test would let uv sync into {chosen}, which may not be its own")
        return run(*argv, **kwargs)

    return guarded


def wheel(folder: Path, name: str, version: str) -> Path:
    """A wheel of one empty module, with no dependencies."""
    module = name.replace("-", "_")
    info = f"{module}-{version}.dist-info"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{module}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(f"{module}.py", "")
        archive.writestr(f"{info}/METADATA",
                         f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        archive.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\n"
                                          "Tag: py3-none-any\n")
        archive.writestr(f"{info}/RECORD", "")
    return path


@pytest.fixture
def local_index(tmp_path):
    """A package index on 127.0.0.1; call it with names and versions to add."""
    root = tmp_path / "index"
    root.mkdir()

    class Quiet(SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=str(root)))
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def publish(name: str, version: str) -> str:
        wheel(root / "files", name, version)
        links = "".join(
            f'<a href="../../files/{path.name}#sha256='
            f'{hashlib.sha256(path.read_bytes()).hexdigest()}">{path.name}</a>\n'
            for path in sorted((root / "files").glob(f"{name.replace('-', '_')}-*")))
        (root / "simple" / name).mkdir(parents=True, exist_ok=True)
        (root / "simple" / name / "index.html").write_text(links)
        return f"http://127.0.0.1:{server.server_port}/simple"

    yield publish
    server.shutdown()
    server.server_close()


def snapshot(root: Path) -> dict[str, tuple]:
    """Every entry under `root`: what it is, its bytes or target, and its mode."""
    found = {}
    for folder, folders, names in os.walk(root):
        for name in [*folders, *names]:
            path = Path(folder, name)
            mode = stat.S_IMODE(os.lstat(path).st_mode)
            if path.is_symlink():
                content = ("link", os.readlink(path))
            elif path.is_dir():
                content = ("folder",)
            else:
                content = ("file", path.read_bytes() if mode & 0o400 else b"")
            found[path.relative_to(root).as_posix()] = (*content, mode)
    return found


def write(root: Path, content: dict[str, str]) -> None:
    """Write these files under `root`, making their folders."""
    for name, text in content.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def pypi_wheels(name: str, version: str) -> str:
    """The `wheels` line a lock has for a PyPI release, one per name and version."""
    name = canonicalize_name(name).replace("-", "_")
    digest = hashlib.sha256(f"{name} {version}".encode()).hexdigest()
    url = (f"https://files.pythonhosted.org/packages/{digest[:2]}/{digest[2:4]}/"
           f"{digest[4:]}/{name}-{version}-py3-none-any.whl")
    return f'wheels = [{{ url = "{url}", hash = "sha256:{digest}" }}]'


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
