"""Real offline end-to-end tests, with authored message data and no model mocks."""

import errno
import hashlib
import json
import os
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
    assert sorted(p.name for p in output.iterdir()) == [
        "original.eml",
        "report.html",
        "report.json",
    ]
    assert output.stat().st_mode & 0o777 == 0o700
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in output.iterdir())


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


def test_report_within_the_shared_budget_round_trips(tmp_path: Path) -> None:
    raw = FIXTURE.read_bytes()
    report = build_report(raw, "synthetic.eml")
    output = tmp_path / "case"
    os.close(write_case(output, raw, report))
    loaded = read_report(output / "report.json")
    assert loaded.provenance.sha256 == report.provenance.sha256
    assert loaded.message.subject == report.message.subject


def test_replaced_case_directory_is_not_written_or_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = tmp_path / "parent"
    parent.mkdir()
    victim = parent / "victim"
    victim.mkdir()
    (victim / "keep-me").write_bytes(b"safe")
    output = parent / "case"
    raw = FIXTURE.read_bytes()
    report = build_report(raw, "synthetic.eml")
    real_rename = os.rename
    swapped = False

    def rename(
        src: str | os.PathLike[str],
        dst: str | os.PathLike[str],
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal swapped
        if not swapped and Path(dst).name == "original.eml":
            swapped = True
            real_rename(output, parent / "held")
            real_rename(victim, output)
            if src_dir_fd is None and dst_dir_fd is None:
                real_rename(src, dst)
            else:
                real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
            raise OSError(errno.EIO, "injected")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "rename", rename)
    with pytest.raises(OSError, match="injected"):
        write_case(output, raw, report)
    assert output.is_dir()
    assert (output / "keep-me").read_bytes() == b"safe"
    assert not (output / "original.eml").exists()
    assert not (output / "report.json").exists()
