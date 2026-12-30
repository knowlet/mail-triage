"""Verify migration recovery after an actual abrupt child-process exit."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from mail_triage import connections, reporting

_CHILD = """
import os
import sys
from mail_triage import connections

case, checkpoint = sys.argv[1:]
real_rename = os.rename
real_unlink = os.unlink

def rename(src, dst, **kwargs):
    real_rename(src, dst, **kwargs)
    source, target = os.fsdecode(src), os.fsdecode(dst)
    if checkpoint == "pointer" and target == ".report-current":
        os._exit(77)
    if source.startswith(".report-public-") and target == checkpoint:
        os._exit(77)

def unlink(path, **kwargs):
    real_unlink(path, **kwargs)
    if checkpoint == "commit" and os.fsdecode(path) == "publish-journal.json":
        os._exit(77)

os.rename = rename
os.unlink = unlink
fd = os.open(case, os.O_RDONLY | os.O_DIRECTORY)
connections._publish(fd, [
    ("report.json", b"new json"),
    ("report.html", b"new html"),
    ("connectors.json", b"new connectors"),
])
os._exit(78)
"""


@pytest.mark.parametrize("checkpoint", ["pointer", "report.json", "report.html", "commit"])
def test_recover_legacy_report_after_process_exit(tmp_path: Path, checkpoint: str) -> None:
    case = tmp_path / "case"
    case.mkdir()
    old = {
        "report.json": b"old json",
        "report.html": b"old html",
        "connectors.json": b"old connectors",
    }
    for name, data in old.items():
        (case / name).write_bytes(data)
    (case / "original.eml").write_bytes(b"immutable evidence")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    completed = subprocess.run(
        [sys.executable, "-c", _CHILD, str(case), checkpoint],
        env=env,
        capture_output=True,
        check=False,
        timeout=15,
    )
    assert completed.returncode == 77, completed.stderr
    fd = os.open(case, os.O_RDONLY | os.O_DIRECTORY)
    try:
        connections._recover_publish(fd)
        connections._recover_publish(fd)
        assert not (case / "publish-journal.json").exists()
        assert (case / "original.eml").read_bytes() == b"immutable evidence"
        if checkpoint == "commit":
            expected = {name: data.replace(b"old", b"new") for name, data in old.items()}
            assert (case / ".report-current").is_symlink()
        else:
            expected = old
            assert not (case / ".report-current").is_symlink()
            assert not (case / "report-view").exists()
            assert all(not (case / name).is_symlink() for name in old)
        for name, contents in expected.items():
            assert (case / name).read_bytes() == contents
        for name in ("report.json", "report.html"):
            assert reporting.read_case_report_file(fd, name, 1024) == expected[name]
        assert not list(case.glob(".backup-*"))
    finally:
        os.close(fd)
