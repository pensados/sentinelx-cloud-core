"""A Unix permission error in pensa-safe-edit says so, in an ERROR[...] line.

sxrep_MZ6CWPECMRRB: a path declared rw in file_ops but not writable by the agent's
OS user ended the helper in a bare traceback, so the hub's secret links could only
answer a generic write_failed (~15% of all secret writes in 14 days). The line
names the path and the cause, never the content being written.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="needs POSIX permissions and a non-root user"
)


def _run(*args):
    return subprocess.run(
        [sys.executable, "-m", "sentinelx_core.vendored.pensa_safe_edit", *map(str, args)],
        capture_output=True, text=True,
    )


@pytest.fixture
def locked_dir(tmp_path):
    d = tmp_path / "locked"
    d.mkdir()
    (d / "app.env").write_text("A=1\n")
    d.chmod(0o555)          # files can't be created or renamed here
    yield d
    d.chmod(0o755)


def test_a_new_file_in_a_read_only_directory(locked_dir, tmp_path):
    new = tmp_path / "secret.txt"
    new.write_text("TOPSECRET-VALUE")
    r = _run(locked_dir / "pw-once", "--mode", "write", "--new-file", new, "--create", "--no-backup")
    out = r.stdout + r.stderr
    assert r.returncode == 1
    assert "ERROR[permission_denied]: Permission denied" in out
    assert "Traceback" not in out and "TOPSECRET-VALUE" not in out


def test_an_existing_file_whose_directory_is_read_only(locked_dir, tmp_path):
    new = tmp_path / "secret.txt"
    new.write_text("TOPSECRET-VALUE")
    r = _run(locked_dir / "app.env", "--mode", "write", "--new-file", new, "--no-backup")
    out = r.stdout + r.stderr
    assert "ERROR[permission_denied]" in out and "its directory" in out
    assert (locked_dir / "app.env").read_text() == "A=1\n"


def test_an_unreadable_file(tmp_path):
    f = tmp_path / "app.env"
    f.write_text("A=1\n")
    f.chmod(0o000)
    try:
        r = _run(f, "--mode", "regex", "--pattern", "A", "--new", "B", "--no-backup")
    finally:
        f.chmod(0o644)
    assert "ERROR[permission_denied]" in r.stdout + r.stderr
