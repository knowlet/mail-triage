"""Keep report staging failures from consuming more disk on every retry."""

import errno
import os
from pathlib import Path

import pytest

from mail_triage import connections, reporting

_OLD = [("report.json", b"old json"), ("report.html", b"old html")]
_NEW = [
    ("report.json", b"new json"),
    ("report.html", b"new html"),
    ("connectors.json", b"new connectors"),
]


def _generations(case: Path) -> set[Path]:
    return {p for p in case.glob(".report-*") if p.is_dir() and not p.is_symlink()}


def _assert_old(case: Path, fd: int) -> None:
    for name, data in _OLD:
        assert (case / name).read_bytes() == data
        assert reporting.read_case_report_file(fd, name, 1024) == data
    assert (case / "original.eml").read_bytes() == b"immutable"
    assert not (case / "publish-journal.json").exists()


@pytest.fixture
def case(tmp_path: Path):
    path = tmp_path / "case"
    path.mkdir()
    (path / "original.eml").write_bytes(b"immutable")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        connections._publish(fd, _OLD)
        yield path, fd
    finally:
        os.close(fd)


@pytest.mark.parametrize("checkpoint", ["report.html", "connectors.json", "parent-fsync"])
def test_failed_unpublished_generation_is_removed(case, monkeypatch, checkpoint):
    path, fd = case
    previous = _generations(path)
    real_rename = os.rename
    real_fsync = os.fsync
    failed = False

    def rename(src, dst, **kwargs):
        nonlocal failed
        if checkpoint != "parent-fsync" and dst == checkpoint and not failed:
            failed = True
            raise OSError(errno.ENOSPC, "synthetic disk full")
        real_rename(src, dst, **kwargs)

    def fsync(descriptor):
        nonlocal failed
        if checkpoint == "parent-fsync" and descriptor == fd and not failed:
            failed = True
            raise OSError(errno.ENOSPC, "synthetic disk full")
        real_fsync(descriptor)

    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", rename)
        patch.setattr(os, "fsync", fsync)
        with pytest.raises(OSError, match="synthetic disk full"):
            connections._publish(fd, _NEW)
    assert failed
    _assert_old(path, fd)
    assert _generations(path) == previous
    connections._publish(fd, _NEW)
    assert (path / "report.json").read_bytes() == b"new json"
    assert previous < _generations(path)


@pytest.mark.parametrize("checkpoint", ["report-view", ".report-current"])
def test_generation_once_visible_is_preserved_after_rollback(case, monkeypatch, checkpoint):
    path, fd = case
    real_rename = os.rename
    opened = None

    def rename(src, dst, **kwargs):
        nonlocal opened
        real_rename(src, dst, **kwargs)
        if dst == checkpoint and opened is None:
            name = (path / "report-view").read_text().strip()
            opened = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
            raise OSError(errno.EIO, "synthetic after exposure")

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "rename", rename)
            with pytest.raises(OSError, match="synthetic after exposure"):
                connections._publish(fd, _NEW)
        _assert_old(path, fd)
        assert opened is not None
        # A reader that opened the briefly visible generation can finish its read.
        assert (
            reporting.read_in_directory(opened, "report.json", reporting.Limits(max_raw_bytes=1024))
            == b"new json"
        )
        assert (
            reporting.read_in_directory(opened, "report.html", reporting.Limits(max_raw_bytes=1024))
            == b"new html"
        )
    finally:
        if opened is not None:
            os.close(opened)


def test_replaced_staged_generation_cannot_be_published(case, monkeypatch):
    path, fd = case
    previous = _generations(path)
    original_create = connections._create_temp
    replacement = None
    moved = path / "moved-generation"

    def create_temp(directory, contents):
        nonlocal replacement
        if directory == fd and contents == b"new connectors":
            (replacement,) = _generations(path) - previous
            replacement.rename(moved)
            replacement.mkdir()
            (replacement / "unrelated.txt").write_bytes(b"do not remove")
        return original_create(directory, contents)

    with monkeypatch.context() as patch:
        patch.setattr(connections, "_create_temp", create_temp)
        with pytest.raises(OSError, match="report generation was replaced"):
            connections._publish(fd, _NEW)
    _assert_old(path, fd)
    assert replacement is not None
    assert (replacement / "unrelated.txt").read_bytes() == b"do not remove"
    assert (moved / "report.json").read_bytes() == b"new json"
    assert previous < _generations(path)
