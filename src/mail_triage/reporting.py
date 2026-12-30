"""Write private local case artifacts without interpreting message markup."""

import ctypes
import errno
import hashlib
import html
import json
import os
import re
import stat
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from uuid import uuid4

from mail_triage.ingest import IngestError, ResourceLimitError, read_eml, read_in_directory
from mail_triage.schemas import Check, Limits, Report

_RENAME_NOREPLACE = 1
_RENAMEAT2: Callable[..., int] | None = None

# Readers and writers share a budget for each representation. HTML escapes
# fields and embeds the full typed JSON in addition to its visible sections,
# so its encoded size can be considerably larger than the standalone JSON.
MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_REPORT_HTML_BYTES = 64 * 1024 * 1024


class ReportLimitError(ValueError):
    """A serialized report exceeds its representation-specific read/write budget."""


def _escape(value: object) -> str:
    # Make invisible controls visible, including terminal escapes and bidi overrides.
    visible = "".join(
        f"\\u{ord(char):04x}"
        if (ord(char) < 32 and char not in "\n\t")
        or 0x202A <= ord(char) <= 0x202E
        or 0x2066 <= ord(char) <= 0x2069
        else char
        for char in str(value)
    )
    return html.escape(visible, quote=True)


def _check(label: str, check: Check) -> str:
    observations = "".join(f"<li>{_escape(item)}</li>" for item in check.observations)
    return (
        f"<article><h3>{_escape(label)} <span>{_escape(check.status)}</span></h3>"
        f"<p>{_escape(check.reason)}</p><ul>{observations}</ul></article>"
    )


def render_html(report: Report) -> str:
    """Return inert HTML; email HTML, URLs and all metadata are escaped text."""
    auth = "".join(
        _check(name.upper(), getattr(report.authentication, name))
        for name in ("spf", "dkim", "dmarc", "alignment")
    )
    ingress = report.authentication.trusted_ingress
    if ingress is not None:
        auth += (
            f"<h3>Ingress evidence source: {_escape(ingress.status)}</h3>"
            f"<p>{_escape(ingress.reason_code)}</p>"
            "<p>Source acceptance is separate from authentication results and message safety.</p>"
            f"<pre>{_escape(json.dumps(ingress.results.model_dump(), indent=2))}</pre>"
        )
    finding_rows = "".join(
        f"<article><h3>{_escape(item.code)}</h3><p>{_escape(item.description)}</p>"
        + "".join(f"<pre>{_escape(value)}</pre>" for value in item.evidence)
        + "</article>"
        for item in report.content.findings
    )
    if not finding_rows:
        finding_rows = (
            "<p>No configured heuristic matched. "
            "This does not establish that the message is safe.</p>"
        )
    previews = "".join(
        f"<h3>Part {_escape(segment.part_id)} · {_escape(segment.kind)}</h3>"
        f"<pre>{_escape(segment.text)}</pre>"
        for segment in report.message.text_segments
    )
    rows = "".join(
        "<tr>"
        + "".join(
            f"<td>{_escape(value)}</td>"
            for value in (
                part.part_id,
                part.media_type,
                part.filename or "—",
                part.decoded_bytes,
                "yes" if part.is_attachment else "no",
                part.sha256,
            )
        )
        + "</tr>"
        for part in report.message.parts
    )
    integrations = "".join(
        _check(name.replace("_", " "), getattr(report.reputation, name))
        for name in type(report.reputation).model_fields
    )
    models = "".join(_check(name, stage) for name, stage in report.model_stages.items())
    warnings = "".join(f"<li>{_escape(value)}</li>" for value in report.warnings)
    raw_json = _escape(json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=True))
    report_kind = (
        "GRAPH ORIGINAL · EXPLICIT CONNECTOR REPORT"
        if report.provenance.source_kind == "graph_original"
        else "OFFLINE CASE REPORT"
    )
    if report.sender_osint_evidence is not None:
        mode = report.sender_osint_evidence.execution_mode
        if mode != "NOT_RUN":
            report_kind = f"{mode} OSINT · EXPLICIT CONNECTOR REPORT"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';
 style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>Mail Triage · Local review</title>
<style>
:root {{color-scheme:light; font-family:system-ui,sans-serif; color:#193047; background:#eef2f6}}
body {{max-width:1120px; margin:32px auto; padding:0 24px 40px}}
header,section {{background:white; padding:24px; margin:20px 0; border-radius:12px}}
h1 {{margin-bottom:8px}} h2 {{margin-top:0}} h3 {{font-size:1rem}}
.badge,span {{background:#fff1cd; color:#674800; padding:4px 8px; border-radius:5px}}
span {{font-size:.75rem}} .muted {{color:#53677b}} article {{border-top:1px solid #dde5ec}}
pre {{white-space:pre-wrap; overflow-wrap:anywhere; background:#f4f7fa; padding:14px;
 border-radius:6px; font-size:.85rem; unicode-bidi:plaintext}}
table {{border-collapse:collapse; width:100%; font-size:.8rem}}
td,th {{padding:9px; text-align:left; border-bottom:1px solid #dde5ec; overflow-wrap:anywhere}}
th {{white-space:nowrap; overflow-wrap:normal}}
.table {{overflow:auto}} code {{overflow-wrap:anywhere}} li {{margin:7px 0}}
</style></head><body>
<header><p class="muted">MAIL TRIAGE · {report_kind}</p>
<h1>{_escape(report.message.subject or "(no subject)")}</h1>
<p><strong class="badge">REVIEW REQUIRED</strong></p>
<p>Heuristic observations support human review. They do not prove phishing, safety, or identity.</p>
<p>Source: {_escape(report.provenance.source_name)} · {report.provenance.raw_bytes} bytes</p>
<p>SHA-256: <code>{_escape(report.provenance.sha256)}</code></p>
<p>Ingested: {_escape(report.provenance.ingested_at.isoformat())}</p></header>
<section><h2>Authentication and alignment</h2>
<p>{_escape(report.authentication.trust_boundary)}</p>{auth}</section>
<section><h2>Content observations</h2>{finding_rows}</section>
<section><h2>Message source as inert text</h2>
<p>HTML below is source text. Links and attachments are not opened or fetched.</p>
{previews}</section>
<section><h2>MIME inventory</h2><div class="table"><table>
<thead><tr><th>Part</th><th>Type</th><th>Filename (untrusted)</th><th>Decoded bytes</th>
<th>Attachment</th><th>SHA-256</th></tr></thead><tbody>{rows}</tbody></table></div></section>
<section><h2>External evidence</h2>{integrations}</section>
<section><h2>Model stages</h2>{models}</section>
<section><h2>Limitations and warnings</h2><ul>{warnings}</ul></section>
<section><details><summary>Full typed report JSON</summary><pre>{raw_json}</pre></details></section>
</body></html>
"""


def report_file_limit(name: str) -> int:
    """Return the byte ceiling for the named report representation."""
    if name == "report.json":
        return MAX_REPORT_BYTES
    if name == "report.html":
        return MAX_REPORT_HTML_BYTES
    raise ValueError("Unsupported report file.")


def check_report_file_size(name: str, payload: bytes) -> None:
    """Refuse bytes that the matching reader would reject."""
    if len(payload) > report_file_limit(name):
        kind = "JSON" if name == "report.json" else "HTML"
        raise ReportLimitError(f"Report {kind} exceeds the shared read/write limit.")


def report_json_bytes(report: Report) -> bytes:
    """Encode report JSON, refusing a file the matching reader cannot load."""
    payload = (report.model_dump_json(indent=2) + "\n").encode("utf-8")
    check_report_file_size("report.json", payload)
    return payload


def report_html_bytes(report: Report) -> bytes:
    """Encode inert HTML within its own bounded read/write ceiling."""
    payload = render_html(report).encode("utf-8")
    check_report_file_size("report.html", payload)
    return payload


_GENERATION_LINK = ".report-current"
_GENERATION_NAME = re.compile(r"\.report-[0-9a-f]{32}")


def read_case_report_file(directory: int, name: str, limit: int) -> bytes:
    """Read one file from the generation both report names currently reference."""
    if name not in {"report.json", "report.html"}:
        raise IngestError("Unsupported report file.")
    try:
        target = os.readlink(_GENERATION_LINK, dir_fd=directory)
    except FileNotFoundError:
        return read_in_directory(directory, name, Limits(max_raw_bytes=limit))
    if _GENERATION_NAME.fullmatch(target) is None:
        raise IngestError("Report generation reference is invalid.")
    generation = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
    try:
        return read_in_directory(generation, name, Limits(max_raw_bytes=limit))
    finally:
        os.close(generation)


def read_report(path: Path) -> Report:
    """Load a case report using the same byte budget as report_json_bytes."""
    try:
        if path.name == "report.json":
            parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                raw = read_case_report_file(parent, "report.json", MAX_REPORT_BYTES)
            finally:
                os.close(parent)
        else:
            raw = read_eml(path, Limits(max_raw_bytes=MAX_REPORT_BYTES))
    except ResourceLimitError:
        raise ReportLimitError("Report JSON exceeds the shared read/write limit.") from None
    return Report.model_validate_json(raw)


def read_report_html(path: Path) -> str:
    """Load the HTML saved in the same generation as ``read_report``."""
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        return read_case_report_file(parent, "report.html", MAX_REPORT_HTML_BYTES).decode("utf-8")
    except ResourceLimitError:
        raise ReportLimitError("Report HTML exceeds the shared read/write limit.") from None
    finally:
        os.close(parent)


def _write_private(directory: int, name: str, contents: bytes) -> None:
    descriptor = os.open(
        name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory
    )
    try:
        os.fchmod(descriptor, 0o600)
        view = memoryview(contents)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError(0, "incomplete case write")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _discard_children(directory: int) -> None:
    # Only remove leaves in an already-owned directory. An unexpected nested
    # directory must not prevent cleanup of the other leaves or be traversed.
    for name in os.listdir(directory):
        with suppress(OSError):
            os.unlink(name, dir_fd=directory)


def _same_directory(parent: int, name: str, identity: os.stat_result) -> bool:
    try:
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except OSError:
        return False
    return (
        stat.S_ISDIR(current.st_mode)
        and current.st_dev == identity.st_dev
        and current.st_ino == identity.st_ino
    )


def _drop_directory(parent: int, name: str, directory: int) -> None:
    """Empty this directory fd and remove its name only when that name still points here."""
    identity = os.fstat(directory)
    with suppress(OSError):
        _discard_children(directory)
    os.close(directory)
    if _same_directory(parent, name, identity):
        with suppress(OSError):
            os.rmdir(name, dir_fd=parent)


def _load_renameat2() -> Callable[..., int]:
    """Resolve renameat2 on first use. Import must not require the symbol."""
    global _RENAMEAT2
    if _RENAMEAT2 is not None:
        return _RENAMEAT2
    function = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if function is None:
        raise OSError(errno.ENOTSUP, "directory rename without replacement is unavailable")
    function.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    function.restype = ctypes.c_int
    loaded: Callable[..., int] = function
    _RENAMEAT2 = loaded
    return loaded


def _directory_is_private(info: os.stat_result) -> bool:
    """True when this user owns a directory that other users cannot write."""
    return (
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and info.st_mode & stat.S_IWUSR != 0
        and info.st_mode & 0o022 == 0
    )


def _private_anchor(output_parent: int) -> tuple[int, bool]:
    """Find a same-device directory other users cannot modify.

    The caller closes the returned descriptor only when the second value is true.
    A shared directory is not used as a fallback: staging is refused when no
    protecting directory is on the output filesystem.
    """
    device = os.fstat(output_parent).st_dev
    current = output_parent
    opened: list[int] = []
    try:
        while True:
            info = os.fstat(current)
            if info.st_dev == device and _directory_is_private(info):
                for extra in opened:
                    if extra != current:
                        os.close(extra)
                return current, current != output_parent
            parent = os.open("..", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            parent_info = os.fstat(parent)
            stopped = (parent_info.st_dev, parent_info.st_ino) == (
                info.st_dev,
                info.st_ino,
            ) or parent_info.st_dev != device
            if stopped:
                os.close(parent)
                break
            opened.append(parent)
            current = parent
    except OSError:
        pass
    for extra in opened:
        os.close(extra)
    raise OSError(errno.EPERM, "case staging requires a private directory")


def _open_created(parent: int, name: str) -> int:
    """Open a directory just created and reject one swapped in before ``open``.

    The inode is recorded before ``open``. A replacement, including an empty one,
    is closed without chmod or unlink. Only the still-empty directory we created
    is returned.
    """
    created = os.stat(name, dir_fd=parent, follow_symlinks=False)
    try:
        descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    except BaseException:
        if _same_directory(parent, name, created):
            with suppress(OSError):
                os.rmdir(name, dir_fd=parent)
        raise
    try:
        current = os.fstat(descriptor)
        if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino) != (
            created.st_dev,
            created.st_ino,
        ):
            raise OSError(errno.ENOENT, "directory was replaced", name)
        if os.listdir(descriptor):
            raise OSError(errno.ENOTEMPTY, "directory was replaced", name)
        if not _same_directory(parent, name, current):
            raise OSError(errno.ENOENT, "directory was replaced", name)
    except BaseException:
        os.close(descriptor)
        if _same_directory(parent, name, created):
            with suppress(OSError):
                os.rmdir(name, dir_fd=parent)
        raise
    return descriptor


def open_output_parent(output: Path) -> int:
    """Open ``output``'s parent without following a symlink and require a free name.

    The caller closes the descriptor and may pass it to :func:`write_case`. A
    symlinked parent raises ``OSError`` instead of being treated as a directory.
    """
    output = output.absolute()
    name = output.name
    if name in {"", ".", ".."} or "/" in name:
        raise ValueError("Case directory name must be a single path component.")
    if output.is_symlink():
        raise FileExistsError(name)
    descriptor = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            # Ownership transfers only after this successful preflight.
            return descriptor
        raise FileExistsError(name)
    except BaseException:
        # A permission change, I/O failure or interruption after open must not
        # leak the caller-invisible descriptor or alter the rejection.
        os.close(descriptor)
        raise


def _rename_noreplace(
    source_dir: int, source: str, dest_dir: int, dest: str, *, expect: os.stat_result
) -> None:
    """Publish ``source`` into another directory without replacing an existing entry."""
    current = os.stat(source, dir_fd=source_dir, follow_symlinks=False)
    if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino) != (
        expect.st_dev,
        expect.st_ino,
    ):
        raise OSError(errno.ENOENT, "staging directory changed", source)
    if _load_renameat2()(
        source_dir,
        os.fsencode(source),
        dest_dir,
        os.fsencode(dest),
        _RENAME_NOREPLACE,
    ):
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise FileExistsError(error, os.strerror(error), dest)
        raise OSError(error, os.strerror(error), dest)


def output_parent_can_publish(output_parent: int) -> None:
    """Require search and write access, and a no-replace directory rename."""
    info = os.fstat(output_parent)
    if not stat.S_ISDIR(info.st_mode):
        raise OSError(errno.ENOTDIR, "output parent is not a directory")
    mode = stat.S_IMODE(info.st_mode)
    euid = os.geteuid()
    if euid != 0:
        if info.st_uid == euid:
            allowed = bool(mode & stat.S_IWUSR and mode & stat.S_IXUSR)
        elif info.st_gid == os.getegid() or info.st_gid in os.getgroups():
            allowed = bool(mode & stat.S_IWGRP and mode & stat.S_IXGRP)
        else:
            allowed = bool(mode & stat.S_IWOTH and mode & stat.S_IXOTH)
        if not allowed:
            raise OSError(errno.EACCES, "output parent is not writable")
    _load_renameat2()


def prove_directory_publish(anchor: int, output_parent: int) -> None:
    """Create a staging directory and rename it onto the output filesystem.

    Mode bits do not show that the mount is writable. A failure here happens
    before any one-shot replay token is consumed.
    """
    probe = f".mail-triage-probe-{uuid4().hex}"
    destination = f".mail-triage-probe-{uuid4().hex}"
    os.mkdir(probe, 0o700, dir_fd=anchor)
    try:
        created = os.stat(probe, dir_fd=anchor, follow_symlinks=False)
        _rename_noreplace(anchor, probe, output_parent, destination, expect=created)
    except BaseException:
        with suppress(OSError):
            os.rmdir(probe, dir_fd=anchor)
        raise
    try:
        os.rmdir(destination, dir_fd=output_parent)
    except OSError:
        with suppress(OSError):
            os.rmdir(probe, dir_fd=anchor)
        raise


def reserve_staging_directory(output_parent: int) -> tuple[int, bool]:
    """Open the private staging directory for ``output_parent``.

    The caller closes the descriptor when the second value is true. Call this
    before any action that cannot be repeated, then pass the descriptor to
    :func:`write_case`.
    """
    return _private_anchor(output_parent)


def write_case(
    output: Path,
    raw: bytes,
    report: Report,
    *,
    parent_fd: int | None = None,
    anchor_fd: int | None = None,
) -> int:
    """Create a private case directory and return its O_RDONLY descriptor.

    The caller closes the descriptor. The case is built under a private
    same-filesystem directory other users cannot modify, then published into the
    output parent with one no-replace rename. ``parent_fd`` is an already-open
    ``O_DIRECTORY|O_NOFOLLOW`` descriptor and is not closed. ``anchor_fd``, when
    given, is a descriptor from :func:`reserve_staging_directory` and is not closed.
    """
    if report.provenance.sha256 != hashlib.sha256(
        raw
    ).hexdigest() or report.provenance.raw_bytes != len(raw):
        raise ValueError("Report provenance does not match the original bytes.")
    payload = report_json_bytes(report)
    html_bytes = report_html_bytes(report)
    # Parent must already exist. Do not create a hierarchy derived from message data.
    output = output.absolute()
    name = output.name
    if name in {"", ".", ".."} or "/" in name:
        raise ValueError("Case directory name must be a single path component.")
    owns_parent = parent_fd is None
    parent = (
        os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        if parent_fd is None
        else parent_fd
    )
    # Names in the output parent can be replaced. Stage under a directory other
    # users cannot write, and bind the inode from before open so an empty
    # replacement is not chmodded or filled.
    anchor = parent
    owns_anchor = False
    staging_root_name = f".mail-triage-{uuid4().hex}"
    staging_root: int | None = None
    case: int | None = None
    generation: str | None = None
    generated: int | None = None
    published = False
    try:
        if anchor_fd is None:
            anchor, owns_anchor = _private_anchor(parent)
        else:
            anchor = anchor_fd
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError(name)
        os.mkdir(staging_root_name, mode=0o700, dir_fd=anchor)
        staging_root = _open_created(anchor, staging_root_name)
        os.fchmod(staging_root, 0o700)
        os.mkdir(name, mode=0o700, dir_fd=staging_root)
        case = _open_created(staging_root, name)
        os.fchmod(case, 0o700)
        generation = f".report-{uuid4().hex}"
        os.mkdir(generation, mode=0o700, dir_fd=case)
        # Hold this inode through publish or rollback. The generation is a
        # directory, not another leaf in the case's cleanup list.
        generated = _open_created(case, generation)
        os.fchmod(generated, 0o700)
        _write_private(generated, "report.json", payload)
        _write_private(generated, "report.html", html_bytes)
        os.fsync(generated)
        _write_private(case, "report-view", (generation + "\n").encode())
        os.symlink(generation, ".report-current", dir_fd=case)
        os.symlink(".report-current/report.json", "report.json", dir_fd=case)
        os.symlink(".report-current/report.html", "report.html", dir_fd=case)
        _write_private(case, "original.eml", raw)
        os.fsync(case)
        os.fsync(staging_root)
        if not _same_directory(case, generation, os.fstat(generated)):
            raise OSError(errno.ENOENT, "report generation was replaced", generation)
        _rename_noreplace(staging_root, name, parent, name, expect=os.fstat(case))
        published = True
        os.fsync(parent)
        return case
    except BaseException:
        if case is not None and not published and staging_root is not None:
            if _same_directory(staging_root, name, os.fstat(case)):
                if (
                    generation is not None
                    and generated is not None
                    and _same_directory(case, generation, os.fstat(generated))
                ):
                    _drop_directory(case, generation, generated)
                    generated = None
                _drop_directory(staging_root, name, case)
            else:
                os.close(case)
        elif case is not None:
            os.close(case)
        raise
    finally:
        if generated is not None:
            os.close(generated)
        if staging_root is not None:
            if _same_directory(anchor, staging_root_name, os.fstat(staging_root)):
                with suppress(OSError):
                    os.rmdir(staging_root_name, dir_fd=anchor)
            os.close(staging_root)
        if owns_anchor:
            os.close(anchor)
        if owns_parent:
            os.close(parent)
