"""Output preflight transfers one fd only on success."""

import asyncio
import errno
import os
from contextlib import suppress
from pathlib import Path

import pytest
from pydantic import SecretStr

from mail_triage import reporting
from mail_triage.connections import ExplicitCredentials, ingest_graph_case
from mail_triage.contract_demo import (
    DEMO_ATTACHMENT_ID,
    DEMO_MESSAGE_ID,
    DEMO_TOKEN,
    demo_settings,
    demo_transport,
)
from mail_triage.transport import ConnectorError

FIXTURE = Path(__file__).parent.parent / "fixtures" / "synthetic-phish.eml"


def _open_fds(fds: list[int]) -> list[int]:
    leaked = []
    for fd in set(fds):
        try:
            os.fstat(fd)
        except OSError as exc:
            assert exc.errno == errno.EBADF
        else:
            leaked.append(fd)
    return leaked


def _close_fds(fds: list[int]) -> None:
    for fd in set(fds):
        with suppress(OSError):
            os.close(fd)


def test_successful_preflight_transfers_a_usable_descriptor(tmp_path: Path) -> None:
    fd = reporting.open_output_parent(tmp_path / "new-case")
    try:
        assert os.path.samestat(os.fstat(fd), tmp_path.stat())
        marker = os.open("marker", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=fd)
        os.close(marker)
        assert (tmp_path / "marker").exists()
    finally:
        os.close(fd)


@pytest.mark.parametrize("kind", ["file", "directory", "symlink"])
def test_existing_output_remains_untouched_and_fd_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    output = tmp_path / "existing"
    if kind == "directory":
        output.mkdir()
    elif kind == "symlink":
        output.symlink_to("missing")
    else:
        output.write_text("preserve")
    identity = output.lstat()
    real_open = os.open
    opened: list[int] = []

    def capture(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if path == tmp_path:
            opened.append(fd)
        return fd

    try:
        with monkeypatch.context() as m:
            m.setattr(reporting.os, "open", capture)
            with pytest.raises(FileExistsError):
                reporting.open_output_parent(output)
        assert _open_fds(opened) == []
        assert os.path.samestat(identity, output.lstat())
        if kind == "file":
            assert output.read_text() == "preserve"
        if kind == "symlink":
            assert os.readlink(output) == "missing"
    finally:
        _close_fds(opened)


@pytest.mark.parametrize(
    "error",
    [PermissionError(errno.EACCES, "denied"), OSError(errno.EIO, "I/O error"), KeyboardInterrupt()],
)
def test_non_missing_stat_errors_preserve_error_and_close_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    opened: list[int] = []
    real_open, real_stat = os.open, os.stat

    def capture(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if path == tmp_path:
            opened.append(fd)
        return fd

    def fail(path, *args, **kwargs):
        if path == "new-case" and kwargs.get("dir_fd") in opened:
            raise error
        return real_stat(path, *args, **kwargs)

    try:
        with monkeypatch.context() as m:
            m.setattr(reporting.os, "open", capture)
            m.setattr(reporting.os, "stat", fail)
            with pytest.raises(type(error)) as raised:
                reporting.open_output_parent(tmp_path / "new-case")
            assert raised.value is error
        assert len(opened) == 1
        assert _open_fds(opened) == []
    finally:
        _close_fds(opened)


@pytest.mark.skipif(os.geteuid() == 0, reason="kernel permission check requires non-root")
def test_real_permission_change_does_not_leak_descriptors_or_start_graph(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "new-case"
    real_open = os.open
    opened: list[int] = []
    calls: list = []
    secret = SecretStr(DEMO_TOKEN)
    credentials = ExplicitCredentials(
        graph_token=secret, assemblyline_key=secret, sublime_key=secret, model_key=secret
    )
    transport = demo_transport(FIXTURE.read_bytes(), calls)

    def drop_search_after_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if path == tmp_path:
            opened.append(fd)
            tmp_path.chmod(0o400)
        return fd

    try:
        with monkeypatch.context() as m:
            m.setattr(reporting.os, "open", drop_search_after_open)
            for _ in range(24):
                tmp_path.chmod(0o700)
                with pytest.raises(ConnectorError) as raised:
                    asyncio.run(
                        ingest_graph_case(
                            demo_settings(),
                            credentials,
                            message_id=DEMO_MESSAGE_ID,
                            attachment_id=DEMO_ATTACHMENT_ID,
                            output=output,
                            inner=transport,
                        )
                    )
                assert raised.value.code == "output_parent_missing"
        assert len(opened) == 24
        assert calls == []
        assert _open_fds(opened) == []
    finally:
        tmp_path.chmod(0o700)
        _close_fds(opened)
    assert not output.exists()
