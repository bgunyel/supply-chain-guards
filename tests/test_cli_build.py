"""`upgrade-safe` builds no dependency it downloads: a build runs its code.

It uses the real `uv`, as test_private_copy_uv.py does, because what is at stake
is what uv does with these flags. uv is run offline, on a cache and settings of the test's
own, against a package that is a source archive given by path. Building it
writes a marker file, so a test can tell that its code ran.
"""
from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from supply_chain_guards import cli

#: Found while the module is imported: each test puts a stand-in for `uv` ahead
#: of it on PATH.
REAL_UV = shutil.which("uv")

LOCK_BEFORE = '# the lock from before\nversion = 1\nrequires-python = ">=3.13"\n'

PROJECT = """\
[project]
name = "the-project"
version = "1.0"
requires-python = ">=3.13"
dependencies = ["marks-when-built"]

[tool.uv]
no-index = true
# What turns a build back on where only --no-build is given.
no-binary-package = ["marks-when-built"]

[tool.uv.sources]
marks-when-built = { path = "packages/marks_when_built-1.0.tar.gz" }
"""

# The archive carries its own build backend and requires nothing, so building it
# needs no download.
ARCHIVE_PYPROJECT = """\
[build-system]
requires = []
build-backend = "backend"
backend-path = ["."]
"""

METADATA = "Metadata-Version: 2.1\nName: marks-when-built\nVersion: 1.0\n"

BACKEND = """\
from pathlib import Path

Path({marker!r}).write_text("built")


def prepare_metadata_for_build_wheel(directory, config_settings=None):
    info = Path(directory, "marks_when_built-1.0.dist-info")
    info.mkdir()
    (info / "METADATA").write_text({metadata!r})
    return info.name


def build_wheel(directory, config_settings=None, metadata_directory=None):
    raise RuntimeError("locking needs no wheel")
"""


def source_archive(path: Path, files: dict[str, str]) -> None:
    path.parent.mkdir(parents=True)
    with tarfile.open(path, "w:gz") as archive:
        for name, content in files.items():
            data = content.encode()
            entry = tarfile.TarInfo(f"{path.name.removesuffix('.tar.gz')}/{name}")
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))


@pytest.fixture
def built(tmp_path, tools, monkeypatch) -> Path:
    """A project that needs a source-only package, under the real uv.

    Returns the marker file that building the package writes. The scanners are
    the fakes; uv reads nothing of this machine's settings or cache.
    """
    assert REAL_UV, "this test needs uv on PATH"
    for variable in [name for name in os.environ if name.startswith("UV_")]:
        monkeypatch.delenv(variable)
    # XDG_CONFIG_HOME, where a user's uv.toml is, is already the test's own.
    monkeypatch.setenv("UV_NO_SYSTEM_CONFIG", "1")
    monkeypatch.setenv("UV_OFFLINE", "1")
    monkeypatch.setenv("UV_CACHE_DIR", str(tmp_path / "uv-cache"))
    monkeypatch.setenv("UV_PYTHON", sys.executable)
    monkeypatch.setenv("UV_PYTHON_DOWNLOADS", "never")
    uv_bin = tmp_path / "real-uv"
    uv_bin.mkdir()
    (uv_bin / "uv").symlink_to(REAL_UV)
    monkeypatch.setenv("PATH", f"{uv_bin}{os.pathsep}{os.environ['PATH']}")

    marker = tmp_path / "built"
    project = tmp_path / "project"
    source_archive(project / "packages" / "marks_when_built-1.0.tar.gz", {
        "PKG-INFO": METADATA,
        "pyproject.toml": ARCHIVE_PYPROJECT,
        "backend.py": BACKEND.format(marker=str(marker), metadata=METADATA),
    })
    (project / "pyproject.toml").write_text(PROJECT)
    (project / "uv.lock").write_text(LOCK_BEFORE)
    monkeypatch.chdir(project)
    return marker


def test_a_source_only_package_stops_the_upgrade_before_its_code_runs(built, tools, guarddog,
                                                                      capfd):
    assert cli.main(["upgrade-safe"]) == 1
    assert not built.exists()
    assert Path("uv.lock").read_text() == LOCK_BEFORE
    assert not Path("uv.lock.preupgrade").exists()
    assert tools.calls("osv-scanner") == [] and not guarddog.log_path.exists()
    # uv's own message names the package, and says what the note tells a reader
    # to look for. Without that, any failure naming the package would do.
    message = " ".join(capfd.readouterr().err.split())
    assert "marks-when-built" in message and "is disabled" in message


def test_without_binary_the_same_resolution_runs_the_packages_code(built):
    """So the test above can fail, and uv still behaves as it was measured to."""
    subprocess.run(["uv", "lock", "--upgrade", "--no-build"], check=True)
    assert built.exists()
