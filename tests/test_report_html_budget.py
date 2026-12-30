"""Report JSON and inert HTML are different serialized sizes."""

import os
from pathlib import Path

import pytest

from mail_triage import connections, reporting
from mail_triage.cli import build_report
from mail_triage.schemas import Limits


def sample_report():
    raw = b"From: sender@example.test\r\nSubject: synthetic\r\n\r\nbody\r\n"
    return raw, build_report(raw, "synthetic.eml")


def test_valid_large_html_is_readable_and_carries_forward(tmp_path: Path):
    # Valid local EML with an explicit text budget; no external connector/model.
    raw = (
        b"From: sender@example.test\r\nSubject: synthetic\r\n"
        b"Content-Type: text/plain\r\n\r\n" + (b"&" * 1000 + b"\r\n") * 1000
    )
    report = build_report(raw, "synthetic.eml", Limits(max_text_chars=2_000_000))
    expected_json = reporting.report_json_bytes(report)
    expected_html = reporting.render_html(report)
    assert len(expected_json) < reporting.MAX_REPORT_BYTES
    assert len(expected_html.encode()) > reporting.MAX_REPORT_BYTES
    case = tmp_path / "case"
    fd = reporting.write_case(case, raw, report)
    try:
        assert reporting.read_report_html(case / "report.html") == expected_html
        # A local report-pair publication of only the JSON member must preserve the
        # exact HTML bytes; this does not invoke a connector.
        connections._publish(fd, [("report.json", expected_json)])
        assert reporting.read_report_html(case / "report.html") == expected_html
        assert reporting.read_report(case / "report.json") == report
        assert (case / "original.eml").read_bytes() == raw
    finally:
        os.close(fd)


def test_html_writer_and_reader_share_exact_byte_boundary(tmp_path, monkeypatch):
    raw, report = sample_report()
    report.warnings.append("合成&<>'" * 50)
    expected = reporting.render_html(report).encode("utf-8")
    monkeypatch.setattr(reporting, "MAX_REPORT_HTML_BYTES", len(expected), raising=False)
    fd = reporting.write_case(tmp_path / "exact", raw, report)
    os.close(fd)
    assert reporting.read_report_html(tmp_path / "exact/report.html").encode() == expected
    monkeypatch.setattr(reporting, "MAX_REPORT_HTML_BYTES", len(expected) - 1)
    with pytest.raises(reporting.ReportLimitError, match="HTML"):
        reporting.read_report_html(tmp_path / "exact/report.html")
    output = tmp_path / "oversized"
    with pytest.raises(reporting.ReportLimitError, match="HTML"):
        descriptor = reporting.write_case(output, raw, report)
        os.close(descriptor)
    assert not output.exists()
    assert not list(tmp_path.glob(".mail-triage-*"))


def test_oversize_html_publish_does_not_replace_current_pair(tmp_path, monkeypatch):
    raw, report = sample_report()
    case = tmp_path / "case"
    fd = reporting.write_case(case, raw, report)
    try:
        old_json = (case / "report.json").read_bytes()
        old_html = (case / "report.html").read_bytes()
        generation = os.readlink(case / ".report-current")
        versions = set(case.glob(".report-*"))
        monkeypatch.setattr(reporting, "MAX_REPORT_HTML_BYTES", len(old_html), raising=False)
        with pytest.raises(reporting.ReportLimitError, match="HTML"):
            connections._publish(fd, [("report.json", old_json), ("report.html", old_html + b"x")])
        assert os.readlink(case / ".report-current") == generation
        assert (case / "report.json").read_bytes() == old_json
        assert (case / "report.html").read_bytes() == old_html
        assert set(case.glob(".report-*")) == versions
        assert (case / "original.eml").read_bytes() == raw
    finally:
        os.close(fd)


def test_json_budget_does_not_increase_with_html_budget(tmp_path, monkeypatch):
    raw, report = sample_report()
    size = len(reporting.report_json_bytes(report))
    monkeypatch.setattr(reporting, "MAX_REPORT_BYTES", size - 1)
    with pytest.raises(reporting.ReportLimitError, match="JSON"):
        reporting.write_case(tmp_path / "case", raw, report)
    assert not (tmp_path / "case").exists()
