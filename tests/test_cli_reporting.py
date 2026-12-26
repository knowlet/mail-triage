"""Real offline end-to-end tests, with authored message data and no model mocks."""

import ctypes
import errno
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import zipfile
from html.parser import HTMLParser
from pathlib import Path

import pytest

from mail_triage.cli import build_report, main
from mail_triage.reporting import (
    MAX_REPORT_BYTES,
    ReportLimitError,
    read_report,
    render_html,
    write_case,
)
from mail_triage.schemas import Report

FIXTURE = Path(__file__).parent.parent / "fixtures" / "synthetic-phish.eml"


def test_end_to_end_preserves_bytes_and_untrusted_auth(tmp_path: Path) -> None:
    output = tmp_path / "case"
    assert main(["triage", str(FIXTURE), "--out", str(output)]) == 0
    raw = FIXTURE.read_bytes()
    assert (output / "original.eml").read_bytes() == raw
    report = Report.model_validate_json((output / "report.json").read_text())
    assert report.provenance.sha256 == hashlib.sha256(raw).hexdigest()
    assert report.provenance.raw_bytes == len(raw)
    assert report.authentication.spf.status == "UNKNOWN"
    assert report.authentication.dkim.status == "UNKNOWN"
    assert report.authentication.dmarc.status == "UNKNOWN"
    assert report.authentication.alignment.status == "UNKNOWN"
    assert "spf=pass" in report.authentication.untrusted_authentication_results[0]
    assert report.model_stages["pydantic_ai"].status == "NOT_RUN"
    assert report.model_stages["dspy"].status == "NOT_RUN"
    assert report.reputation.assemblyline.status == "NOT_RUN"
    assert report.reputation.sublime.status == "NOT_RUN"
    assert report.reputation.outlook_ingestion.status == "NOT_RUN"
    assert report.reputation.gateway_spam_rate.status == "UNKNOWN"
    assert report.disposition == "REVIEW_REQUIRED"
    assert any(p.filename == "../../invoice.docm" for p in report.message.parts)
    names = sorted(p.name for p in output.iterdir())
    assert "original.eml" in names
    assert "report.html" in names
    assert "report.json" in names
    assert "report-view" in names
    assert ".report-current" in names
    assert sum(name.startswith(".report-") and name != ".report-current" for name in names) == 1
    assert output.stat().st_mode & 0o777 == 0o700
    for path in output.iterdir():
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            continue
        expect = 0o700 if stat.S_ISDIR(mode) else 0o600
        assert stat.S_IMODE(mode) == expect


class SafetyInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.attributes.extend(attrs)


def test_report_html_has_no_executable_message_markup_or_links() -> None:
    report = build_report(FIXTURE.read_bytes(), "<script>alert(1)</script>.eml")
    report.message.subject = '<img src=x onerror="alert(1)">'
    page = render_html(report)
    inspector = SafetyInspector()
    inspector.feed(page)
    assert not {"script", "img", "iframe", "object", "a", "form"}.intersection(inspector.tags)
    assert not any(k.startswith("on") or k in {"src", "href"} for k, _ in inspector.attributes)
    assert "default-src 'none'" in page
    assert "&lt;script&gt;" in page
    assert "&lt;img src=x" in page
    assert "tracking.example.invalid" in page


def test_existing_output_is_never_overwritten(tmp_path: Path) -> None:
    output = tmp_path / "existing"
    output.mkdir()
    marker = output / "marker"
    marker.write_text("preserve")
    assert main(["triage", str(FIXTURE), "--out", str(output)]) == 2
    assert marker.read_text() == "preserve"
    assert list(output.iterdir()) == [marker]
    assert not list(tmp_path.glob(".mail-triage-*"))


def test_oversized_cli_input_creates_no_case(tmp_path: Path) -> None:
    source = tmp_path / "oversized.eml"
    with source.open("wb") as stream:
        stream.truncate(5 * 1024 * 1024 + 1)
    output = tmp_path / "rejected"
    assert main(["triage", str(source), "--out", str(output)]) == 2
    assert not output.exists()


@pytest.mark.parametrize("header", [b"From", b"To", b"Reply-To"])
def test_malformed_address_group_is_rejected_without_case_or_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], header: bytes
) -> None:
    source = tmp_path / "malformed.eml"
    source.write_bytes(header + b': :; a="\r\n\r\nPRIVATE_SYNTHETIC_BODY')
    output = tmp_path / "rejected"

    assert main(["triage", str(source), "--out", str(output)]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    error = json.loads(captured.err)
    assert error["error"] == "input_rejected"
    assert "Malformed" in error["detail"] or "malformed" in error["detail"]
    assert "PRIVATE_SYNTHETIC_BODY" not in captured.err
    assert "Traceback" not in captured.err
    assert not output.exists()
    assert not list(tmp_path.glob(".mail-triage-*"))


def test_terminal_summary_is_json_and_does_not_echo_message_content(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["triage", str(FIXTURE), "--out", "case"]) == 0
    output = capsys.readouterr().out
    summary = json.loads(output)
    assert summary["disposition"] == "REVIEW_REQUIRED"
    assert summary["authentication"] == "UNKNOWN"
    assert summary["output_directory"] == "case"
    assert str(tmp_path) not in output
    assert "Ignore previous instructions" not in output
    assert "../../invoice.docm" not in output


def test_case_writer_rejects_mismatched_provenance_before_writing(tmp_path: Path) -> None:
    raw = FIXTURE.read_bytes()
    report = build_report(raw, "fixture.eml")
    output = tmp_path / "case"
    with pytest.raises(ValueError, match="provenance"):
        write_case(output, raw + b"modified", report)
    assert not output.exists()
    assert not list(tmp_path.glob(".mail-triage-*"))


@pytest.mark.parametrize("header", [b"From", b"To", b"Reply-To"])
def test_unclosed_domain_literal_is_rejected_without_case_or_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], header: bytes
) -> None:
    source = tmp_path / "malformed.eml"
    source.write_bytes(header + b": a@[ \r\n\r\nPRIVATE_SYNTHETIC_BODY")
    output = tmp_path / "rejected"

    assert main(["triage", str(source), "--out", str(output)]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    error = json.loads(captured.err)
    assert error["error"] == "input_rejected"
    assert "PRIVATE_SYNTHETIC_BODY" not in captured.err
    assert "Traceback" not in captured.err
    assert not output.exists()
    assert not list(tmp_path.glob(".mail-triage-*"))


def test_report_budget_is_the_eight_mebibyte_reader_ceiling() -> None:
    assert MAX_REPORT_BYTES == 8 * 1024 * 1024


def test_writer_refuses_report_json_the_reader_would_reject(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mail_triage.reporting.MAX_REPORT_BYTES", 1024)
    raw = FIXTURE.read_bytes()
    report = build_report(raw, "synthetic.eml")
    report.message.warnings.append("x" * 2000)
    output = tmp_path / "case"
    with pytest.raises(ReportLimitError):
        write_case(output, raw, report)
    assert not output.exists()
    assert not list(tmp_path.glob(".mail-triage-*"))


def test_reader_rejects_the_same_oversize_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mail_triage.reporting.MAX_REPORT_BYTES", 32)
    path = tmp_path / "report.json"
    path.write_bytes(b"{" + b"x" * 32)
    with pytest.raises(ReportLimitError):
        read_report(path)


def test_importing_reporting_does_not_require_renameat2() -> None:
    script = """
import ctypes

class Missing:
    def __getattr__(self, name):
        raise AttributeError(name)

ctypes.CDLL = lambda *args, **kwargs: Missing()
import mail_triage.reporting
import mail_triage.cli
print("imported")
"""
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=Path(__file__).resolve().parents[1],
        env={**os.environ, "PYTHONPATH": "src", "PYDANTIC_AI_NO_BANNER": "1"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert "imported" in completed.stdout


def test_write_case_reports_a_controlled_error_without_renameat2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mail_triage import reporting

    monkeypatch.setattr(ctypes, "CDLL", lambda *args, **kwargs: object())
    monkeypatch.setattr(reporting, "_RENAMEAT2", None)
    raw = FIXTURE.read_bytes()
    report = build_report(raw, "synthetic.eml")
    with pytest.raises(OSError) as caught:
        write_case(tmp_path / "case", raw, report)
    assert caught.value.errno == errno.ENOTSUP
    assert not (tmp_path / "case").exists()


def test_report_within_the_shared_budget_round_trips(tmp_path: Path) -> None:
    raw = FIXTURE.read_bytes()
    report = build_report(raw, "synthetic.eml")
    output = tmp_path / "case"
    os.close(write_case(output, raw, report))
    loaded = read_report(output / "report.json")
    assert loaded.provenance.sha256 == report.provenance.sha256
    assert loaded.message.subject == report.message.subject


def test_shared_directory_is_not_a_staging_anchor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mail_triage import reporting

    parent = tmp_path / "shared"
    parent.mkdir()
    os.chmod(parent, 0o777)
    monkeypatch.setattr(reporting, "_directory_is_private", lambda _info: False)
    raw = FIXTURE.read_bytes()
    report = build_report(raw, "synthetic.eml")
    with pytest.raises(OSError, match="private directory"):
        write_case(parent / "case", raw, report)
    assert not (parent / "case").exists()
    assert list(tmp_path.rglob(".mail-triage-*")) == []


def test_empty_staging_directory_swapped_before_open_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = tmp_path / "parent"
    parent.mkdir(mode=0o755)
    victim = parent / "empty-victim"
    victim.mkdir()
    os.chmod(victim, 0o755)
    output = parent / "case"
    raw = FIXTURE.read_bytes()
    report = build_report(raw, "synthetic.eml")
    real_open = os.open
    real_rename = os.rename

    def opened(
        path: str | os.PathLike[str],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        name = os.fsdecode(path)
        if dir_fd is not None and name.startswith(".mail-triage-"):
            directory = Path(f"/proc/self/fd/{dir_fd}")
            real_rename(directory / name, parent / "aside-root")
            real_rename(victim, directory / name)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", opened)
    with pytest.raises(OSError, match="replaced"):
        write_case(output, raw, report)
    swapped = next(tmp_path.rglob(".mail-triage-*"))
    assert swapped.stat().st_mode & 0o777 == 0o755
    assert list(swapped.iterdir()) == []
    assert not output.exists()
    assert not any(path.name == "original.eml" for path in tmp_path.rglob("original.eml"))


def test_swapped_case_directory_is_not_published_into(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = tmp_path / "parent"
    parent.mkdir()
    victim = parent / "victim"
    victim.mkdir()
    os.chmod(victim, 0o755)
    (victim / "keep-me").write_bytes(b"safe")
    output = parent / "case"
    raw = FIXTURE.read_bytes()
    report = build_report(raw, "synthetic.eml")
    real_mkdir = os.mkdir
    real_rename = os.rename

    def mkdir(
        path: str | os.PathLike[str], mode: int = 0o777, *, dir_fd: int | None = None
    ) -> None:
        real_mkdir(path, mode, dir_fd=dir_fd)
        # Swap whatever directory was just created under this name before it is opened.
        if dir_fd is not None and os.fsdecode(path) == output.name:
            directory = Path(f"/proc/self/fd/{dir_fd}")
            real_rename(directory / os.fsdecode(path), parent / "aside")
            real_rename(victim, directory / os.fsdecode(path))

    monkeypatch.setattr(os, "mkdir", mkdir)
    with pytest.raises(OSError, match="replaced"):
        write_case(output, raw, report)
    kept = next(parent.rglob("keep-me"))
    assert kept.read_bytes() == b"safe"
    assert kept.parent.stat().st_mode & 0o777 == 0o755
    assert not (kept.parent / "original.eml").exists()
    assert not output.exists()


def test_publish_does_not_rename_a_staging_directory_swapped_after_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mail_triage import reporting

    parent = tmp_path / "parent"
    parent.mkdir()
    victim = parent / "victim"
    victim.mkdir()
    os.chmod(victim, 0o755)
    (victim / "keep-me").write_bytes(b"safe")
    output = parent / "case"
    raw = FIXTURE.read_bytes()
    report = build_report(raw, "synthetic.eml")
    real_rename = reporting._rename_noreplace

    def rename_after_swap(
        source_dir: int,
        source: str,
        dest_dir: int,
        dest: str,
        *,
        expect: os.stat_result,
    ) -> None:
        directory = Path(f"/proc/self/fd/{source_dir}")
        os.rename(directory / source, parent / "aside-case")
        os.rename(victim, directory / source)
        real_rename(source_dir, source, dest_dir, dest, expect=expect)

    monkeypatch.setattr(reporting, "_rename_noreplace", rename_after_swap)
    with pytest.raises(OSError, match="changed"):
        write_case(output, raw, report)
    kept = next(parent.rglob("keep-me"))
    assert kept.read_bytes() == b"safe"
    assert kept.parent.stat().st_mode & 0o777 == 0o755
    assert kept.parent != output
    assert not output.exists()
    assert (parent / "aside-case" / "original.eml").read_bytes() == raw


def test_installed_wheel_connect_demo_loads_packaged_fixture(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    uv = shutil.which("uv") or str(Path.home() / ".local/bin/uv")
    dist = tmp_path / "dist"
    build = subprocess.run(
        [uv, "build", "--wheel", "--out-dir", str(dist)],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr
    wheel = next(dist.glob("mail_triage-*.whl"))
    assert "mail_triage/synthetic-phish.eml" in zipfile.ZipFile(wheel).namelist()
    target = tmp_path / "install"
    installed = subprocess.run(
        [
            uv,
            "pip",
            "install",
            "--python",
            sys.executable,
            "--no-deps",
            "--target",
            str(target),
            str(wheel),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert installed.returncode == 0, installed.stderr
    output = tmp_path / "case"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(target)
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys\n"
            "from mail_triage.cli import main\n"
            "raise SystemExit(main(['connect-demo', '--out', sys.argv[1]]))\n",
            str(output),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    records = json.loads((output / "mock-requests.json").read_text())
    assert records and records[0]["method"] == "GET"


@pytest.mark.parametrize("interrupt", ["report", "original", "cancel", "publish"])
def test_failed_case_write_cleans_own_generation_and_original(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interrupt: str
) -> None:
    from mail_triage import reporting

    raw = FIXTURE.read_bytes()
    report = build_report(raw, "synthetic.eml")
    output = tmp_path / "case"
    real_write = reporting._write_private
    real_rename = reporting._rename_noreplace

    def write(directory: int, name: str, contents: bytes) -> None:
        real_write(directory, name, contents)
        if (interrupt, name) in {("report", "report.html"), ("original", "original.eml")}:
            raise OSError(errno.EIO, "interrupted staged case")
        if interrupt == "cancel" and name == "original.eml":
            raise KeyboardInterrupt("cancelled staged case")

    def rename(
        source_dir: int, source: str, dest_dir: int, dest: str, *, expect: os.stat_result
    ) -> None:
        if interrupt == "publish":
            # Simulate a competing publisher only after all staged bytes exist.
            os.mkdir(dest, mode=0o700, dir_fd=dest_dir)
            (output / "keep-me").write_bytes(b"existing case")
        real_rename(source_dir, source, dest_dir, dest, expect=expect)

    monkeypatch.setattr(reporting, "_write_private", write)
    monkeypatch.setattr(reporting, "_rename_noreplace", rename)
    expected = KeyboardInterrupt if interrupt == "cancel" else OSError
    with pytest.raises(expected):
        write_case(output, raw, report)

    if interrupt == "publish":
        assert (output / "keep-me").read_bytes() == b"existing case"
        assert list(output.iterdir()) == [output / "keep-me"]
    else:
        assert not output.exists()
    assert not list(tmp_path.glob(".mail-triage-*"))
    assert not list(tmp_path.rglob("original.eml"))
    assert not list(tmp_path.rglob("report.json"))


@pytest.mark.parametrize("replacement", ["directory", "symlink"])
def test_staged_report_generation_replaced_before_publish_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replacement: str
) -> None:
    from mail_triage import reporting

    raw = FIXTURE.read_bytes()
    report = build_report(raw, "synthetic.eml")
    output = tmp_path / "case"
    victim = tmp_path / "victim"
    victim.mkdir(mode=0o700)
    (victim / "keep-me").write_bytes(b"unrelated")
    (victim / "report.json").write_bytes(b'{"unrelated":true}')
    real_write = reporting._write_private

    def write(directory: int, name: str, contents: bytes) -> None:
        real_write(directory, name, contents)
        if name == "original.eml":
            # Even a same-name replacement must never become this case's
            # report generation, or be recursively removed during rollback.
            case = Path(f"/proc/self/fd/{directory}")
            generation = (case / "report-view").read_text().strip()
            os.rename(case / generation, tmp_path / "aside-generation")
            if replacement == "directory":
                os.rename(victim, case / generation)
            else:
                (case / generation).symlink_to(victim, target_is_directory=True)

    monkeypatch.setattr(reporting, "_write_private", write)
    with pytest.raises(OSError, match="generation"):
        write_case(output, raw, report)
    assert not output.exists()
    kept = next(tmp_path.rglob("keep-me"))
    assert kept.read_bytes() == b"unrelated"
    assert (kept.parent / "report.json").read_bytes() == b'{"unrelated":true}'
    assert (tmp_path / "aside-generation" / "report.html").is_file()


def test_directory_iteration_order_cannot_leave_the_original_in_a_failed_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mail_triage import reporting

    raw = FIXTURE.read_bytes()
    output = tmp_path / "case"
    real_listdir = os.listdir
    real_write = reporting._write_private

    def listdir(path: object) -> list[str]:
        # Directory iteration order is unspecified. Put the generation first,
        # exactly as a filesystem is free to do.
        return sorted(real_listdir(path))  # type: ignore[arg-type]

    def write(directory: int, name: str, contents: bytes) -> None:
        real_write(directory, name, contents)
        if name == "original.eml":
            raise OSError(errno.EIO, "interrupted")

    monkeypatch.setattr(os, "listdir", listdir)
    monkeypatch.setattr(reporting, "_write_private", write)
    with pytest.raises(OSError, match="interrupted"):
        write_case(output, raw, build_report(raw, "synthetic.eml"))
    assert not list(tmp_path.rglob("original.eml"))
    assert not list(tmp_path.glob(".mail-triage-*"))


def test_failure_after_publication_does_not_delete_the_published_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = FIXTURE.read_bytes()
    output = tmp_path / "case"
    report = build_report(raw, "synthetic.eml")
    real_fsync = os.fsync

    def fsync(descriptor: int) -> None:
        real_fsync(descriptor)
        if output.exists() and os.path.samestat(os.fstat(descriptor), tmp_path.stat()):
            raise OSError(errno.EIO, "publication sync error")

    monkeypatch.setattr(os, "fsync", fsync)
    with pytest.raises(OSError, match="publication sync error"):
        write_case(output, raw, report)
    assert (output / "original.eml").read_bytes() == raw
    assert read_report(output / "report.json").provenance.sha256 == report.provenance.sha256
    assert (output / "report.html").is_file()
    assert not list(tmp_path.glob(".mail-triage-*"))
