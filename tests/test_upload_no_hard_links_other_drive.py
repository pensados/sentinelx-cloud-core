"""overwrite=false onto another drive without hard links still lands the file.

sxrep_2EQYEQ4K3WG2: a transfer_file to E:\\ on a Windows laptop (overwrite=false)
moved all 212 MB and then failed with "[WinError 1] Incorrect function". The
staging area was on C:, so the first hard link failed with EXDEV; the copy on E:
was then hard-linked to its final name, and E: (most likely FAT32 or exFAT) has no
hard links. The copy was deleted and nothing was left. Here os.link fails across
devices, and on the destination drive with EINVAL, which is how Windows reports
ERROR_INVALID_FUNCTION.
"""

from __future__ import annotations

import errno
import os

import pytest

from sentinelx_core.executor import HandlerError
from sentinelx_core.handlers import upload


@pytest.fixture
def no_links_on_other_drive(tmp_path, monkeypatch):
    staging = tmp_path / "C" / ".sentinelx_uploads" / "abc"
    staging.mkdir(parents=True)
    other = tmp_path / "E" / "LSDCV5"
    other.mkdir(parents=True)

    def link(src, dst, *a, **kw):
        if str(src).startswith(str(staging)):
            raise OSError(errno.EXDEV, "The system cannot move the file to a different disk drive")
        raise OSError(errno.EINVAL, "Incorrect function")
    monkeypatch.setattr(upload.os, "link", link)
    return staging, other


def test_lands_on_a_drive_without_hard_links(no_links_on_other_drive):
    staging, other = no_links_on_other_drive
    tmp = staging / "assembled"
    tmp.write_bytes(b"tar" * 10000)
    dest = other / "batch01.tar"
    upload._finalize(tmp, dest, overwrite=False)
    assert dest.read_bytes() == b"tar" * 10000
    assert not tmp.exists()
    assert [p.name for p in other.iterdir()] == ["batch01.tar"]   # no .part left


def test_an_existing_file_is_still_never_overwritten(no_links_on_other_drive):
    staging, other = no_links_on_other_drive
    tmp = staging / "assembled"
    tmp.write_bytes(b"new")
    dest = other / "batch01.tar"
    dest.write_bytes(b"old")
    with pytest.raises(HandlerError) as exc:
        upload._finalize(tmp, dest, overwrite=False)
    assert exc.value.code == "conflict"
    assert dest.read_bytes() == b"old"
    assert [p.name for p in other.iterdir()] == ["batch01.tar"]   # copy cleaned up


def test_overwrite_true_was_never_affected(no_links_on_other_drive, monkeypatch):
    staging, other = no_links_on_other_drive
    tmp = staging / "assembled"
    tmp.write_bytes(b"x")
    dest = other / "f"
    upload._finalize(tmp, dest, overwrite=True)
    assert dest.read_bytes() == b"x"
    assert os.listdir(other) == ["f"]
