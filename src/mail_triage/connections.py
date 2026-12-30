"""Explicit connector orchestration. Normal local triage never imports this module."""

from __future__ import annotations

import asyncio
import contextvars
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Literal, NamedTuple
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from mail_triage import reporting
from mail_triage.assemblyline_results import PollingReport, poll_submission
from mail_triage.cli import build_report
from mail_triage.graph_ingest import GraphAdapter, GraphAttachmentMetadata, GraphBundle, GraphConfig
from mail_triage.ingest import IngestError, ResourceLimitError, read_in_directory
from mail_triage.model_adapter import ModelConfig, configured_review
from mail_triage.model_workflow import ModelReview
from mail_triage.reporting import (
    ReportLimitError,
    open_output_parent,
    read_case_report_file,
    report_html_bytes,
    report_json_bytes,
    write_case,
)
from mail_triage.schemas import Check, Limits, Report
from mail_triage.service_adapters import (
    AssemblylineAdapter,
    AssemblylineConfig,
    ConnectorResult,
    SublimeAdapter,
    SublimeConfig,
    SubmissionClaims,
)
from mail_triage.transport import ConnectorError


class ConnectorSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    graph: GraphConfig = Field(default_factory=GraphConfig)
    assemblyline: AssemblylineConfig = Field(default_factory=AssemblylineConfig)
    sublime: SublimeConfig = Field(default_factory=SublimeConfig)
    model: ModelConfig = Field(default_factory=ModelConfig)


class ExplicitCredentials(BaseModel):
    """Only explicitly supplied process input; never environment/keychain discovery."""

    model_config = ConfigDict(extra="forbid")
    graph_token: SecretStr | None = None
    assemblyline_key: SecretStr | None = None
    sublime_key: SecretStr | None = None
    model_key: SecretStr | None = None


class GraphSource(BaseModel):
    model_config = ConfigDict(extra="forbid")
    execution_mode: Literal["MOCK", "CONFIGURED"]
    wrapper_sha256: str
    original_sha256: str
    mailbox: str
    wrapper_message_id: str
    original_attachment_id: str
    source_endpoint: str
    attachment_metadata: GraphAttachmentMetadata
    wrapper_artifact: str = "wrapper.eml"
    original_artifact: str = "original.eml"
    original_byte_source: str = "Graph itemAttachment /$value response, not MIME reserialization"


class ConnectorRun(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["1.0"] = "1.0"
    execution_mode: Literal["MOCK", "CONFIGURED"]
    status: Literal["COMPLETED", "PARTIAL"]
    graph: GraphSource
    assemblyline: ConnectorResult
    sublime: ConnectorResult
    model: ModelReview
    assemblyline_analysis: PollingReport | None = None
    # Set when local cancellation wins after a stage has already produced a result.
    cancelled: bool = False


class SavedAssemblylineSubmission(BaseModel):
    """Local receipt binding for GET-only recovery, not a trust attestation."""

    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["1.0"] = "1.0"
    execution_mode: Literal["MOCK", "CONFIGURED"]
    endpoint_policy_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    receipt: ConnectorResult


def _save(path: Path, contents: bytes, *, replace: bool = False) -> None:
    """Fixed filenames within this run's new private case directory only."""
    if not replace:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return
    descriptor, name = tempfile.mkstemp(prefix=".update-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


# Readers of these case files use these ceilings. Writers must refuse anything larger.
MAX_SUBMISSION_BYTES = 64 * 1024
MAX_CONNECTORS_BYTES = 1024 * 1024
_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}")
_BACKUP_NAME = re.compile(r"\.backup-[0-9a-f]{32}")
_STAGED_NAME = re.compile(r"\.update-[0-9a-f]{32}")
_READBACK_NAME = re.compile(r"assemblyline-readback-[0-9a-f]{32}\.json")
_SNAPSHOT_FILES = frozenset(
    {
        "assemblyline-analysis.json",
        "assemblyline-submission.json",
        "connectors.json",
        "graph-provenance.json",
        "report-view",
        ".report-current",
        "report.html",
        "report.json",
        "wrapper.eml",
    }
)
_JOURNAL_FIELDS = frozenset({"name", "backup", "staged", "existed"})
_PUBLISH_JOURNAL = "publish-journal.json"


class _Held(NamedTuple):
    descriptor: int
    task: asyncio.Task[object]
    dev: int
    ino: int


_CASE_LOCK: contextvars.ContextVar[_Held | None] = contextvars.ContextVar(
    "mail_triage_case_lock", default=None
)
_LOCK_POLL_SECONDS = 0.01


def _check_name(name: str) -> None:
    if _FILE_NAME.fullmatch(name) is None:
        raise ConnectorError("case_rejected")


def _write_all(descriptor: int, contents: bytes) -> None:
    view = memoryview(contents)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError(0, "incomplete case write")
        view = view[written:]


def _limited(contents: bytes, limit: int, code: str) -> bytes:
    if len(contents) > limit:
        raise ConnectorError(code)
    return contents


def _model_bytes(model: BaseModel, limit: int, code: str) -> bytes:
    return _limited((model.model_dump_json(indent=2) + "\n").encode(), limit, code)


def _create_temp(directory: int, contents: bytes) -> str:
    name = f".update-{uuid4().hex}"
    descriptor = os.open(
        name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory
    )
    try:
        _write_all(descriptor, contents)
        os.fsync(descriptor)
    except BaseException:
        os.close(descriptor)
        with suppress(OSError):
            os.unlink(name, dir_fd=directory)
        raise
    os.close(descriptor)
    return name


def _entry_kind(directory: int, name: str) -> str:
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return "absent"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    if stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        return "replaceable"
    return "other"


def _exists(directory: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _snapshot_target(name: str) -> bool:
    return name in _SNAPSHOT_FILES or _READBACK_NAME.fullmatch(name) is not None


def _journal_entries(raw: bytes) -> list[dict[str, object]]:
    """Return journal entries only when every one is a snapshot the writer can publish.

    Validation finishes before any live name is changed. ``original.eml`` is not a
    snapshot target, and backup metadata must match whether the name already existed.
    """
    value = json.loads(raw)
    if not isinstance(value, dict) or value.get("version") != 1:
        raise ConnectorError("case_rejected")
    entries = value.get("entries")
    if not isinstance(entries, list):
        raise ConnectorError("case_rejected")
    checked: list[dict[str, object]] = []
    names: set[str] = set()
    backups: set[str] = set()
    staged_names: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != _JOURNAL_FIELDS:
            raise ConnectorError("case_rejected")
        name = entry["name"]
        backup = entry["backup"]
        staged = entry["staged"]
        existed = entry["existed"]
        if not isinstance(name, str) or not _snapshot_target(name) or name in names:
            raise ConnectorError("case_rejected")
        if not isinstance(existed, bool):
            raise ConnectorError("case_rejected")
        if existed:
            if (
                not isinstance(backup, str)
                or _BACKUP_NAME.fullmatch(backup) is None
                or backup in backups
            ):
                raise ConnectorError("case_rejected")
            backups.add(backup)
        elif backup is not None:
            raise ConnectorError("case_rejected")
        if staged is not None and (
            not isinstance(staged, str)
            or _STAGED_NAME.fullmatch(staged) is None
            or staged in staged_names
        ):
            raise ConnectorError("case_rejected")
        names.add(name)
        if isinstance(staged, str):
            staged_names.add(staged)
        checked.append(entry)
    return checked


def _read_small(directory: int, name: str) -> bytes | None:
    try:
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise ConnectorError("case_rejected")
        chunks: list[bytes] = []
        total = 0
        while total <= 64 * 1024:
            chunk = os.read(descriptor, 64 * 1024 + 1 - total)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
            total += len(chunk)
        raise ConnectorError("case_rejected")
    finally:
        os.close(descriptor)


def _sweep_orphan_backups(directory: int) -> None:
    """Remove backups left after the journal was deleted and before cleanup finished."""
    removed = False
    for name in os.listdir(directory):
        if _BACKUP_NAME.fullmatch(name) is None:
            continue
        try:
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode):
            continue
        os.unlink(name, dir_fd=directory)
        removed = True
    if removed:
        os.fsync(directory)


def _recover_publish(directory: int) -> None:
    """Finish or undo an interrupted snapshot publish before the case is read.

    The journal is written before any live name changes. A kill between those
    changes leaves the journal, and the next lock holder restores the previous
    files instead of observing a missing report.
    """
    raw = _read_small(directory, _PUBLISH_JOURNAL)
    if raw is None:
        _sweep_orphan_backups(directory)
        return
    entries = _journal_entries(raw)
    for entry in reversed(entries):
        name = str(entry["name"])
        backup = entry["backup"]
        staged = entry["staged"]
        existed = bool(entry["existed"])
        if existed and isinstance(backup, str) and _exists(directory, backup):
            if not _exists(directory, name):
                os.rename(backup, name, src_dir_fd=directory, dst_dir_fd=directory)
            else:
                current = os.stat(name, dir_fd=directory, follow_symlinks=False)
                previous = os.stat(backup, dir_fd=directory, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == (previous.st_dev, previous.st_ino):
                    os.unlink(backup, dir_fd=directory)
                else:
                    # Replace the live name in one rename. Unlinking it first would
                    # leave the report missing if the process dies before the rename.
                    os.rename(backup, name, src_dir_fd=directory, dst_dir_fd=directory)
        elif not existed and _exists(directory, name):
            os.unlink(name, dir_fd=directory)
        if isinstance(staged, str) and _exists(directory, staged):
            os.unlink(staged, dir_fd=directory)
    # The pointer has to match the restored files before the journal disappears.
    _retarget_report_current(directory)
    os.fsync(directory)
    with suppress(FileNotFoundError):
        os.unlink(_PUBLISH_JOURNAL, dir_fd=directory)
    os.fsync(directory)


def _write_journal(directory: int, entries: list[dict[str, object]]) -> None:
    payload = json.dumps({"version": 1, "entries": entries}, separators=(",", ":"))
    encoded = (payload + "\n").encode()
    temporary = f".journal-{uuid4().hex}"
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=directory,
    )
    try:
        _write_all(descriptor, encoded)
        os.fsync(descriptor)
    except BaseException:
        os.close(descriptor)
        with suppress(OSError):
            os.unlink(temporary, dir_fd=directory)
        raise
    os.close(descriptor)
    try:
        os.rename(temporary, _PUBLISH_JOURNAL, src_dir_fd=directory, dst_dir_fd=directory)
    except BaseException:
        with suppress(OSError):
            os.unlink(temporary, dir_fd=directory)
        raise
    os.fsync(directory)


_REPORT_PAIR = ("report.json", "report.html")
_GENERATION_NAME = re.compile(r"\.report-[0-9a-f]{32}")


def _discard_unpublished_generation(
    directory: int, name: str, generated: int, temporary: str | None = None
) -> None:
    """Discard only our known files in a still-named, never-published generation."""
    identity = os.fstat(generated)
    if not reporting._same_directory(directory, name, identity):
        return
    for filename in (*_REPORT_PAIR, temporary):
        if filename is not None:
            with suppress(OSError):
                os.unlink(filename, dir_fd=generated)
    if reporting._same_directory(directory, name, identity):
        with suppress(OSError):
            os.rmdir(name, dir_fd=directory)
            os.fsync(directory)


def _verify_report_generation(directory: int, name: str, generated: int) -> None:
    if not reporting._same_directory(directory, name, os.fstat(generated)):
        raise OSError(errno.ENOENT, "report generation was replaced", name)


def _write_report_generation(directory: int, payload: dict[str, bytes]) -> tuple[str, int]:
    """Stage one complete pair and transfer ownership of the directory fd."""
    for filename in _REPORT_PAIR:
        reporting.check_report_file_size(filename, payload[filename])
    name = f".report-{uuid4().hex}"
    os.mkdir(name, 0o700, dir_fd=directory)
    generated = reporting._open_created(directory, name)
    temporary: str | None = None
    try:
        os.fchmod(generated, 0o700)
        for filename in _REPORT_PAIR:
            temporary = _create_temp(generated, payload[filename])
            os.rename(temporary, filename, src_dir_fd=generated, dst_dir_fd=generated)
            temporary = None
        os.fsync(generated)
        os.fsync(directory)
        _verify_report_generation(directory, name, generated)
    except BaseException:
        try:
            with suppress(OSError):
                _discard_unpublished_generation(directory, name, generated, temporary)
        finally:
            os.close(generated)
        raise
    return name, generated


def _point_report_current(directory: int, generation: str) -> None:
    temporary = f".report-link-{uuid4().hex}"
    os.symlink(generation, temporary, dir_fd=directory)
    os.rename(temporary, ".report-current", src_dir_fd=directory, dst_dir_fd=directory)
    os.fsync(directory)


def _link_public_reports(directory: int) -> None:
    """Point the public report names at the current generation."""
    for name, target in (
        ("report.json", ".report-current/report.json"),
        ("report.html", ".report-current/report.html"),
    ):
        try:
            if os.readlink(name, dir_fd=directory) == target:
                continue
        except OSError:
            pass
        temporary = f".report-public-{uuid4().hex}"
        os.symlink(target, temporary, dir_fd=directory)
        os.rename(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
    os.fsync(directory)


def _retarget_report_current(directory: int) -> None:
    raw = _read_small(directory, "report-view")
    if raw is None:
        return
    generation = raw.decode("ascii", "replace").strip()
    if _GENERATION_NAME.fullmatch(generation) is None:
        return
    try:
        os.stat(generation, dir_fd=directory, follow_symlinks=False)
    except OSError:
        return
    _point_report_current(directory, generation)


def _publish(directory: int, files: list[tuple[str, bytes]]) -> None:
    """Stage every file, record a journal, then replace live names in place.

    Existing files stay linked at their names until ``rename`` puts the new
    bytes there, so a kill cannot leave ``report.json`` absent. Every backup
    link is synced before the first live replacement. The journal restores the
    previous generation if that publish did not finish.
    """
    _recover_publish(directory)
    staged: list[tuple[str, str]] = []
    generation: str | None = None
    generated: int | None = None
    generation_may_be_visible = False
    try:
        report_payload = {name: contents for name, contents in files if name in _REPORT_PAIR}
        rest = [(name, contents) for name, contents in files if name not in _REPORT_PAIR]
        if report_payload:
            for filename in _REPORT_PAIR:
                kind = _entry_kind(directory, filename)
                if kind == "directory":
                    raise IsADirectoryError(
                        errno.EISDIR, "case snapshot target is a directory", filename
                    )
                if kind == "other":
                    raise OSError(
                        errno.EINVAL, "case snapshot target is not a regular file", filename
                    )
                if filename not in report_payload:
                    report_payload[filename] = read_case_report_file(
                        directory, filename, reporting.report_file_limit(filename)
                    )
            generation, generated = _write_report_generation(directory, report_payload)
            rest.append(("report-view", (generation + "\n").encode()))
        prepared: list[tuple[str, str, bool, str]] = []
        for name, contents in rest:
            _check_name(name)
            kind = _entry_kind(directory, name)
            if kind == "directory":
                raise IsADirectoryError(errno.EISDIR, "case snapshot target is a directory", name)
            if kind == "other":
                raise OSError(errno.EINVAL, "case snapshot target is not a regular file", name)
            temporary = _create_temp(directory, contents)
            staged.append((temporary, name))
            prepared.append((temporary, name, kind != "absent", f".backup-{uuid4().hex}"))
        entries: list[dict[str, object]] = [
            {
                "name": name,
                "backup": backup if existed else None,
                "staged": temporary,
                "existed": existed,
            }
            for temporary, name, existed, backup in prepared
        ]
        # Legacy cases have regular public report files and no current pointer.
        # Journal these names before switching either, so recovery also restores
        # the first migration if publication is interrupted.
        if generation is not None:
            for name in (".report-current", *_REPORT_PAIR):
                existed = _exists(directory, name)
                entries.append(
                    {
                        "name": name,
                        "backup": f".backup-{uuid4().hex}" if existed else None,
                        "staged": None,
                        "existed": existed,
                    }
                )
        if generation is not None and generated is not None:
            _verify_report_generation(directory, generation, generated)
        _write_journal(directory, entries)
        for entry in entries:
            backup = entry["backup"]
            if isinstance(backup, str):
                os.link(
                    str(entry["name"]),
                    backup,
                    src_dir_fd=directory,
                    dst_dir_fd=directory,
                    follow_symlinks=False,
                )
        # Make every backup durable before any live name changes. A later crash
        # can then restore one generation instead of skipping a missing backup.
        os.fsync(directory)
        for temporary, name, _existed, _backup in prepared:
            if name == "report-view":
                # The marker itself exposes the generation name to readers.
                generation_may_be_visible = True
            os.rename(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
        if generation is not None and generated is not None:
            _verify_report_generation(directory, generation, generated)
            # A failing pointer update may already have exposed its target.
            # Keep such generations available to readers even after rollback.
            generation_may_be_visible = True
            _point_report_current(directory, generation)
            _link_public_reports(directory)
            _verify_report_generation(directory, generation, generated)
    except BaseException:
        _recover_publish(directory)
        if generation is not None and generated is not None and not generation_may_be_visible:
            with suppress(OSError):
                _discard_unpublished_generation(directory, generation, generated)
        raise
    else:
        # The new snapshot is already synced. Drop the journal and make that
        # drop durable before deleting any backup, so a crash cannot restore
        # one file and leave another on the new generation.
        os.unlink(_PUBLISH_JOURNAL, dir_fd=directory)
        os.fsync(directory)
        for entry in entries:
            saved_backup = entry["backup"]
            if isinstance(saved_backup, str):
                # The snapshot is committed. Recovery sweeps any leftover backup.
                with suppress(OSError):
                    os.unlink(saved_backup, dir_fd=directory)
    finally:
        if generated is not None:
            os.close(generated)
        for temporary, _name in staged:
            with suppress(OSError):
                os.unlink(temporary, dir_fd=directory)


def _read_if_present(directory: int, name: str, limit: int) -> bytes | None:
    try:
        return read_in_directory(directory, name, Limits(max_raw_bytes=limit))
    except IngestError as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            return None
        raise


def _read_case_report(directory: int) -> Report:
    try:
        raw = read_case_report_file(directory, "report.json", reporting.MAX_REPORT_BYTES)
    except ResourceLimitError:
        raise ReportLimitError("Report JSON exceeds the shared read/write limit.") from None
    return Report.model_validate_json(raw)


def _analysis_files(analysis: PollingReport) -> list[tuple[str, bytes]]:
    contents = (analysis.model_dump_json(indent=2) + "\n").encode()
    return [
        (f"assemblyline-readback-{uuid4().hex}.json", contents),
        ("assemblyline-analysis.json", contents),
    ]


def _source(bundle: GraphBundle, mock: bool) -> GraphSource:
    return GraphSource(
        execution_mode="MOCK" if mock else "CONFIGURED",
        wrapper_sha256=bundle.wrapper_sha256,
        original_sha256=bundle.original_sha256,
        mailbox=bundle.mailbox,
        wrapper_message_id=bundle.wrapper_message_id,
        original_attachment_id=bundle.original_attachment_id,
        source_endpoint=bundle.source_endpoint,
        attachment_metadata=bundle.metadata,
    )


def _endpoint_identity(config: AssemblylineConfig) -> str:
    if config.endpoint is None:
        raise ConnectorError("assemblyline_not_configured")
    return hashlib.sha256(
        json.dumps(
            {"origin": config.endpoint.origin, "pinned_ip": config.endpoint.pinned_ip},
            sort_keys=True,
        ).encode()
    ).hexdigest()


def _analysis_check(receipt: ConnectorResult, analysis: PollingReport | None) -> Check:
    if analysis is None or analysis.status == "NOT_RUN":
        return Check(status=receipt.status, reason=receipt.reason)
    observations = [
        f"Execution: {analysis.execution_mode}; readback: {analysis.status}",
        f"Completion checks: {analysis.polls}; bounded GET exchanges: {len(analysis.requests)}",
        "External analysis is untrusted and does not authenticate the sender.",
    ]
    if analysis.analysis is not None:
        observations.extend(
            [
                f"Raw external max_score: {analysis.analysis.raw_max_score}",
                "This score is neither a phishing probability nor a locally calibrated verdict.",
                f"Service errors: {analysis.analysis.error_count}; "
                f"partial results: {analysis.analysis.partial_result_count}",
            ]
        )
    return Check(
        status="OBSERVED" if analysis.status == "COMPLETED" else "ERROR",
        reason=f"Assemblyline readback: {analysis.reason}; receipt remains separate.",
        observations=observations,
    )


def _run_status(
    assemblyline: ConnectorResult,
    sublime: ConnectorResult,
    model: ModelReview,
    analysis: PollingReport | None,
    *,
    cancelled: bool = False,
) -> Literal["COMPLETED", "PARTIAL"]:
    # A cancelled run stays partial even when every stage result succeeded.
    if cancelled:
        return "PARTIAL"
    if "ERROR" in (assemblyline.status, sublime.status, model.status):
        return "PARTIAL"
    if (
        sublime.reason == "cancelled_before_dispatch"
        or model.reason == "Skipped after cancellation."
    ):
        return "PARTIAL"
    if analysis is not None and analysis.status not in {"COMPLETED", "NOT_RUN"}:
        return "PARTIAL"
    return "COMPLETED"


def _try_lock(descriptor: int) -> bool:
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (BlockingIOError, InterruptedError):
        return False
    return True


def _release_directory(descriptor: int) -> None:
    try:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def _open_directory(case: Path) -> int:
    try:
        descriptor = os.open(case, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ConnectorError("case_rejected") from exc
    try:
        if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise ConnectorError("case_rejected")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


async def _open_case(case: Path) -> int:
    pending = asyncio.create_task(asyncio.to_thread(_open_directory, case))
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        try:
            descriptor = await asyncio.shield(pending)
        except BaseException:
            raise asyncio.CancelledError from None
        os.close(descriptor)
        raise


def _directory_matches(case: Path, held: _Held) -> bool:
    try:
        info = os.stat(case, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == (held.dev, held.ino)


def _require_case_marker(directory: int) -> None:
    """Require the immutable original before recovery may rename or delete names."""
    try:
        descriptor = os.open(
            "original.eml", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
    except OSError as exc:
        raise ConnectorError("case_rejected") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ConnectorError("case_rejected")
    finally:
        os.close(descriptor)


async def _lock_directory(descriptor: int, cancel: asyncio.Event | None) -> None:
    while True:
        if _try_lock(descriptor):
            return
        # Someone else holds the directory. A cancel event must not sit inside
        # a blocking flock until that owner finishes.
        if cancel is not None and cancel.is_set():
            raise ConnectorError("cancelled")
        await asyncio.sleep(_LOCK_POLL_SECONDS)


@asynccontextmanager
async def _case_directory(
    case: Path, cancel: asyncio.Event | None = None, *, directory: int | None = None
) -> AsyncIterator[int]:
    """Own the case directory inode for one read-modify-write.

    The flock and every later open, rename, and fsync use this file descriptor.
    Replacing the case path does not retarget the snapshot. A nested call from
    the owning task reuses the fd only when the requested path is still that
    inode. A task that merely inherited the context variable locks its own fd.
    ``directory``, when given, is the descriptor returned by case creation.
    """
    held = _CASE_LOCK.get()
    task = asyncio.current_task()
    if held is not None and task is not None and task is held.task:
        if directory is not None or not _directory_matches(case, held):
            raise ConnectorError("case_rejected")
        yield held.descriptor
        return
    descriptor = directory if directory is not None else await _open_case(case)
    try:
        await _lock_directory(descriptor, cancel)
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or task is None:
            raise ConnectorError("case_rejected")
        _require_case_marker(descriptor)
        _recover_publish(descriptor)
        state = _Held(descriptor, task, info.st_dev, info.st_ino)
        token = _CASE_LOCK.set(state)
    except BaseException:
        os.close(descriptor)
        raise
    try:
        yield descriptor
    finally:
        _CASE_LOCK.reset(token)
        _release_directory(descriptor)


async def resume_assemblyline_case(
    settings: ConnectorSettings,
    credentials: ExplicitCredentials,
    *,
    case: Path,
    allow_egress: bool = False,
    inner: httpx.MockTransport | None = None,
    cancel: asyncio.Event | None = None,
) -> PollingReport:
    """Read only a saved submission; this path cannot submit or resubmit anything."""
    if inner is not None and not isinstance(inner, httpx.MockTransport):
        raise ConnectorError("mock_transport_required")
    if inner is None and not allow_egress:
        raise ConnectorError("egress_not_authorized")
    config = settings.assemblyline
    if not config.enabled or not config.polling.enabled or config.endpoint is None:
        raise ConnectorError("assemblyline_polling_not_enabled")
    if credentials.assemblyline_key is None:
        raise ConnectorError("explicit_credentials_required")
    async with _case_directory(case, cancel) as directory:
        try:
            saved = SavedAssemblylineSubmission.model_validate_json(
                read_in_directory(
                    directory,
                    "assemblyline-submission.json",
                    Limits(max_raw_bytes=MAX_SUBMISSION_BYTES),
                )
            )
            original = read_in_directory(directory, "original.eml", settings.graph.limits)
            report = _read_case_report(directory)
            connectors = _read_if_present(directory, "connectors.json", MAX_CONNECTORS_BYTES)
            run = ConnectorRun.model_validate_json(connectors) if connectors is not None else None
        except (ValueError, RecursionError):
            raise ConnectorError("saved_case_rejected") from None
        receipt = saved.receipt
        expected_mode = "MOCK" if inner is not None else "CONFIGURED"
        if (
            saved.execution_mode != expected_mode
            or receipt.execution_mode != ("MOCK" if inner is not None else "LIVE")
            or saved.endpoint_policy_sha256 != _endpoint_identity(config)
            or receipt.service != "assemblyline"
            or receipt.status != "OBSERVED"
            or receipt.external_id is None
            or receipt.source_origin != config.endpoint.origin
            or receipt.input_sha256 != hashlib.sha256(original).hexdigest()
            or report.provenance.sha256 != receipt.input_sha256
            or (run is not None and run.assemblyline != receipt)
        ):
            raise ConnectorError("saved_case_identity_mismatch")
        analysis = await poll_submission(
            config.endpoint,
            config.username or "",
            receipt.external_id,
            receipt.input_sha256,
            credentials.assemblyline_key,
            config.polling,
            inner=inner,
            cancel=cancel,
        )
        report.reputation.assemblyline = _analysis_check(receipt, analysis)
        if run is not None:
            run.assemblyline_analysis = analysis
            run.status = _run_status(
                receipt, run.sublime, run.model, analysis, cancelled=run.cancelled
            )
        # Reject an unreadable or oversized snapshot before replacing any file.
        report_bytes = report_json_bytes(report)
        html_bytes = report_html_bytes(report)
        files = _analysis_files(analysis)
        if run is not None:
            files.append(
                (
                    "connectors.json",
                    _model_bytes(run, MAX_CONNECTORS_BYTES, "connectors_too_large"),
                )
            )
        files.append(("report.json", report_bytes))
        files.append(("report.html", html_bytes))
        _publish(directory, files)
        return analysis


async def ingest_graph_case(
    settings: ConnectorSettings,
    credentials: ExplicitCredentials,
    *,
    message_id: str,
    attachment_id: str,
    output: Path,
    allow_egress: bool = False,
    inner: httpx.MockTransport | None = None,
    cancel: asyncio.Event | None = None,
) -> ConnectorRun:
    """Fetch one selected report, save both artifacts, and run explicit stages once.

    A mock transport is the only way to run this function without allow_egress.
    It is code-injected, never selected by email or configuration file content.
    """
    if inner is not None and not isinstance(inner, httpx.MockTransport):
        raise ConnectorError("mock_transport_required")
    if inner is None and not allow_egress:
        raise ConnectorError("egress_not_authorized")
    if cancel is not None and cancel.is_set():
        raise ConnectorError("cancelled")
    # Open the real parent before any network call. A symlink is not a directory.
    try:
        parent = open_output_parent(output)
    except FileExistsError:
        raise ConnectorError("output_already_exists") from None
    except (OSError, ValueError):
        raise ConnectorError("output_parent_missing") from None
    try:
        return await _ingest_with_parent(
            settings,
            credentials,
            message_id=message_id,
            attachment_id=attachment_id,
            output=output,
            allow_egress=allow_egress,
            inner=inner,
            cancel=cancel,
            parent=parent,
        )
    finally:
        os.close(parent)


async def _ingest_with_parent(
    settings: ConnectorSettings,
    credentials: ExplicitCredentials,
    *,
    message_id: str,
    attachment_id: str,
    output: Path,
    allow_egress: bool,
    inner: httpx.MockTransport | None,
    cancel: asyncio.Event | None,
    parent: int,
) -> ConnectorRun:
    for enabled, secret in (
        (settings.graph.enabled, credentials.graph_token),
        (settings.assemblyline.enabled, credentials.assemblyline_key),
        (settings.sublime.enabled, credentials.sublime_key),
        (settings.model.enabled, credentials.model_key),
    ):
        if enabled and (secret is None or not secret.get_secret_value().strip()):
            raise ConnectorError("explicit_credentials_required")
    if not settings.graph.enabled:
        raise ConnectorError("graph_not_enabled")
    if credentials.graph_token is None:
        raise ConnectorError("explicit_credentials_required")

    bundle = await GraphAdapter(settings.graph, inner=inner).fetch(
        message_id,
        attachment_id,
        token=credentials.graph_token,
        cancel=cancel,
    )
    mock = inner is not None
    mode: Literal["MOCK", "CONFIGURED"] = "MOCK" if mock else "CONFIGURED"
    source = _source(bundle, mock)
    report = build_report(bundle.original, "original.eml", settings.graph.limits)
    report.provenance.source_kind = "graph_original"
    report.reputation.outlook_ingestion = Check(
        status="OBSERVED",
        reason=f"{mode}: selected Graph wrapper and itemAttachment MIME fetched separately.",
        observations=[
            f"Wrapper SHA-256: {source.wrapper_sha256}",
            f"Original SHA-256: {source.original_sha256}",
            "Graph retrieval does not authenticate the original sender or its headers.",
        ],
    )
    report.warnings = [
        "All message data and external/model output remain untrusted; review is required.",
        "MOCK contract execution: no live tenant, service, model or real credentials used."
        if mock
        else "Explicit configured connectors ran; inspect each outcome in connectors.json.",
        "Authentication and gateway spam rate remain UNKNOWN without independent evidence.",
        "This application never executes/unpacks attachments or follows message URLs.",
        "Model input is limited to subject 998, text 8000, and 32 findings with 160-character "
        "descriptions and one 160-character evidence excerpt each.",
        *report.message.warnings,
    ]
    # Preserve bytes before any POST. A later timeout leaves the case and intent records intact.
    # Keep the creation fd. Reopening the path would accept a directory that replaced it.
    case_directory = write_case(output, bundle.original, report, parent_fd=parent)
    async with _case_directory(output, cancel, directory=case_directory) as directory:
        _publish(
            directory,
            [
                ("wrapper.eml", bundle.wrapper),
                (
                    "graph-provenance.json",
                    (source.model_dump_json(indent=2) + "\n").encode(),
                ),
            ],
        )
        if cancel is not None and cancel.is_set():
            raise ConnectorError("cancelled")
        claims = SubmissionClaims(output / "submissions", parent_fd=directory)
        assemblyline = await AssemblylineAdapter(settings.assemblyline, inner=inner).analyze(
            bundle.original, credential=credentials.assemblyline_key or SecretStr(""), claims=claims
        )
        analysis: PollingReport | None = None
        if assemblyline.status == "OBSERVED" and assemblyline.external_id is not None:
            saved = SavedAssemblylineSubmission(
                execution_mode=mode,
                endpoint_policy_sha256=_endpoint_identity(settings.assemblyline),
                receipt=assemblyline,
            )
            # A durable SID must exist before any polling await or cancellation can occur.
            _publish(
                directory,
                [
                    (
                        "assemblyline-submission.json",
                        _model_bytes(saved, MAX_SUBMISSION_BYTES, "submission_too_large"),
                    )
                ],
            )
            report.reputation.assemblyline = _analysis_check(assemblyline, None)
            _publish(
                directory,
                [
                    ("report.json", report_json_bytes(report)),
                    ("report.html", report_html_bytes(report)),
                ],
            )
            analysis = (
                await resume_assemblyline_case(
                    settings,
                    credentials,
                    case=output,
                    allow_egress=allow_egress,
                    inner=inner,
                    cancel=cancel,
                )
                if settings.assemblyline.polling.enabled
                else None
            )
        if (analysis is not None and analysis.status == "CANCELLED") or (
            cancel is not None and cancel.is_set()
        ):
            sublime = ConnectorResult(
                status="NOT_RUN", service="sublime", reason="cancelled_before_dispatch"
            )
            model = ModelReview(status="NOT_RUN", reason="Skipped after cancellation.")
        else:
            sublime = await SublimeAdapter(settings.sublime, inner=inner).analyze(
                bundle.original, credential=credentials.sublime_key or SecretStr(""), claims=claims
            )
            if cancel is not None and cancel.is_set():
                model = ModelReview(status="NOT_RUN", reason="Skipped after cancellation.")
            else:
                model = await configured_review(
                    settings.model,
                    subject=report.message.subject,
                    body_text="\n".join(segment.text for segment in report.message.text_segments),
                    findings=report.content.findings,
                    credential=credentials.model_key,
                    inner=inner,
                )
        report.reputation.assemblyline = _analysis_check(assemblyline, analysis)
        report.reputation.sublime = Check(status=sublime.status, reason=sublime.reason)
        report.model_stages["pydantic_ai"] = Check(
            status=model.status,
            reason=model.reason,
            observations=[f"Backend: {model.backend_kind}", *model.input_warnings]
            + ([model.opinion.model_dump_json()] if model.opinion else []),
        )
        cancelled_run = (analysis is not None and analysis.status == "CANCELLED") or (
            model.reason == "Skipped after cancellation."
        )
        # A review that already returned kept its result above; cancellation is
        # still a property of the run, not a claim that the model did not run.
        if cancel is not None and cancel.is_set():
            cancelled_run = True
        status = _run_status(assemblyline, sublime, model, analysis, cancelled=cancelled_run)
        run = ConnectorRun(
            execution_mode=mode,
            status=status,
            graph=source,
            assemblyline=assemblyline,
            sublime=sublime,
            model=model,
            assemblyline_analysis=analysis,
            cancelled=cancelled_run,
        )
        connector_bytes = _model_bytes(run, MAX_CONNECTORS_BYTES, "connectors_too_large")
        report_bytes = report_json_bytes(report)
        html_bytes = report_html_bytes(report)
        _publish(
            directory,
            [
                ("connectors.json", connector_bytes),
                ("report.json", report_bytes),
                ("report.html", html_bytes),
            ],
        )
        return run
