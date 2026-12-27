"""End-to-end connector orchestration with local HTTP mocks, never live services."""

import argparse
import asyncio
import errno
import hashlib
import io
import json
import os
import signal
import stat
import threading
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from mail_triage import connector_cli, graph_ingest
from mail_triage.assemblyline_results import PollingPolicy
from mail_triage.cli import main
from mail_triage.connections import (
    MAX_CONNECTORS_BYTES,
    ConnectorRun,
    ExplicitCredentials,
    ingest_graph_case,
    resume_assemblyline_case,
)
from mail_triage.contract_demo import (
    DEMO_ATTACHMENT_ID,
    DEMO_MESSAGE_ID,
    DEMO_TOKEN,
    FIXTURE_SHA256,
    demo_settings,
    demo_transport,
    demo_wrapper,
)
from mail_triage.model_adapter import ModelConfig
from mail_triage.reporting import write_case
from mail_triage.schemas import Report
from mail_triage.service_adapters import AssemblylineConfig, SublimeAdapter, SublimeConfig
from mail_triage.transport import ConnectorError, EndpointPolicy

FIXTURE = Path(__file__).parent.parent / "fixtures" / "synthetic-phish.eml"


def credentials():
    dummy = SecretStr(DEMO_TOKEN)
    return ExplicitCredentials(
        graph_token=dummy, assemblyline_key=dummy, sublime_key=dummy, model_key=dummy
    )


def execute(output, *, settings=None, secrets=None, inner=None):
    return asyncio.run(
        ingest_graph_case(
            settings or demo_settings(),
            secrets or credentials(),
            message_id=DEMO_MESSAGE_ID,
            attachment_id=DEMO_ATTACHMENT_ID,
            output=output,
            inner=inner if inner is not None else demo_transport(FIXTURE.read_bytes(), []),
        )
    )


def test_six_request_mock_contract_preserves_independent_byte_identities_and_unknown_auth(tmp_path):
    raw = FIXTURE.read_bytes()
    calls = []
    output = tmp_path / "case"
    result = execute(output, inner=demo_transport(raw, calls))
    assert result.status == "COMPLETED"
    assert result.execution_mode == result.model.backend_kind == "MOCK"
    assert result.assemblyline.execution_mode == result.sublime.execution_mode == "MOCK"
    assert len(calls) == 6
    assert [item["method"] for item in calls] == ["GET", "GET", "GET", "POST", "POST", "POST"]
    assert (output / "original.eml").read_bytes() == raw
    assert (output / "wrapper.eml").read_bytes() == demo_wrapper(raw)
    assert result.graph.original_sha256 == FIXTURE_SHA256
    assert result.graph.wrapper_sha256 == hashlib.sha256(demo_wrapper(raw)).hexdigest()
    assert result.graph.wrapper_sha256 != result.graph.original_sha256
    assert result.graph.attachment_metadata.attachment_id == DEMO_ATTACHMENT_ID
    report = Report.model_validate_json((output / "report.json").read_bytes())
    assert report.provenance.source_kind == "graph_original"
    assert report.provenance.sha256 == FIXTURE_SHA256
    assert report.message.subject != "Synthetic user report wrapper"
    for name in ("spf", "dkim", "dmarc", "alignment"):
        assert getattr(report.authentication, name).status == "UNKNOWN"
    assert report.reputation.gateway_spam_rate.status == "UNKNOWN"
    assert report.model_stages["dspy"].status == "NOT_RUN"
    assert report.disposition == "REVIEW_REQUIRED"
    html = (output / "report.html").read_text()
    assert "GRAPH ORIGINAL" in html and "MOCK" in html
    assert "&lt;script&gt;" in html and "<script>" not in html
    assert "<img" not in html and '<a href="https:' not in html
    assert report.content.findings
    assert result.model.opinion.finding_ids[0] in [f.code for f in report.content.findings]
    # Secrets and raw upstream bodies are not part of typed connector evidence.
    for name in ("connectors.json", "graph-provenance.json", "report.json", "report.html"):
        assert DEMO_TOKEN not in (output / name).read_text()
        assert stat.S_IMODE((output / name).stat().st_mode) == 0o600
    assert stat.S_IMODE(output.stat().st_mode) == 0o700
    assert len(list((output / "submissions").glob("*.json"))) == 2


def test_mock_demo_cli_outputs_actual_json_and_inert_request_log(tmp_path, capsys):
    output = tmp_path / "demo"
    assert main(["connect-demo", "--out", str(output)]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["execution_mode"] == summary["model_backend"] == "MOCK"
    assert summary["status"] == "COMPLETED"
    assert summary["authentication"] == "UNKNOWN"
    records = json.loads((output / "mock-requests.json").read_bytes())
    assert len(records) == 6
    assert all(item["execution_mode"] == "MOCK" for item in records)
    assert "Authorization" not in json.dumps(records) and DEMO_TOKEN not in json.dumps(records)
    assert main(["connect-demo", "--out", str(output)]) == 2
    assert json.loads(capsys.readouterr().err)["error"] == "output_already_exists"


def test_pipeline_needs_explicit_egress_when_no_mock_and_never_discovers_credentials(tmp_path):
    with pytest.raises(ConnectorError, match="egress_not_authorized"):
        asyncio.run(
            ingest_graph_case(
                demo_settings(), credentials(), message_id="x", attachment_id="y", output=tmp_path
            )
        )


@pytest.mark.parametrize("field", ["graph_token", "assemblyline_key", "sublime_key", "model_key"])
def test_all_enabled_credentials_checked_before_any_request(tmp_path, field):
    calls = []
    secrets = credentials().model_copy(update={field: None})
    with pytest.raises(ConnectorError, match="explicit_credentials_required"):
        execute(
            tmp_path / "case", secrets=secrets, inner=demo_transport(FIXTURE.read_bytes(), calls)
        )
    assert calls == []
    assert not (tmp_path / "case").exists()


def test_disabled_post_stages_are_not_run_not_simulated_success(tmp_path):
    settings = demo_settings().model_copy(
        update={
            "assemblyline": AssemblylineConfig(),
            "sublime": SublimeConfig(),
            "model": ModelConfig(),
        }
    )
    calls = []
    result = execute(
        tmp_path / "case", settings=settings, inner=demo_transport(FIXTURE.read_bytes(), calls)
    )
    assert len(calls) == 3
    assert result.assemblyline.status == result.sublime.status == result.model.status == "NOT_RUN"
    assert result.model.backend_kind == "UNCONFIGURED"


def test_service_timeout_is_partial_preserves_bytes_and_intent_and_runs_other_stages(tmp_path):
    calls = []
    normal = demo_transport(FIXTURE.read_bytes(), calls)
    failed_posts = []

    async def timeout(request):
        if request.headers["host"] == "assemblyline.example.invalid":
            failed_posts.append(request)
            # The claim must exist durably before bytes can be submitted.
            assert len(list((tmp_path / "case" / "submissions").glob("*.json"))) == 1
            raise httpx.ReadTimeout("do not persist " + DEMO_TOKEN)
        return await normal.handle_async_request(request)

    result = execute(tmp_path / "case", inner=httpx.MockTransport(timeout))
    assert result.status == "PARTIAL"
    assert result.assemblyline.status == "ERROR"
    assert result.sublime.status == result.model.status == "OBSERVED"
    assert result.assemblyline.reason == "request_timeout_outcome_unknown"
    assert len(failed_posts) == 1
    assert (tmp_path / "case" / "original.eml").read_bytes() == FIXTURE.read_bytes()
    assert DEMO_TOKEN not in (tmp_path / "case" / "connectors.json").read_text()


@pytest.mark.parametrize("kind", ["directory", "symlink", "missing_parent", "parent_symlink"])
def test_output_conflicts_fail_before_graph_requests(tmp_path, kind):
    calls = []
    output = tmp_path / "case"
    code = "output_already_exists"
    if kind == "directory":
        output.mkdir()
    elif kind == "symlink":
        output.symlink_to(tmp_path / "absent")
    elif kind == "parent_symlink":
        real = tmp_path / "real-parent"
        real.mkdir()
        linked = tmp_path / "linked-parent"
        linked.symlink_to(real, target_is_directory=True)
        output = linked / "case"
        code = "output_parent_missing"
    else:
        output = tmp_path / "absent" / "case"
        code = "output_parent_missing"
    with pytest.raises(ConnectorError, match=code):
        execute(output, inner=demo_transport(FIXTURE.read_bytes(), calls))
    assert calls == []


def graph_args(config, output):
    return [
        "graph-ingest",
        "--config",
        str(config),
        "--message-id",
        DEMO_MESSAGE_ID,
        "--attachment-id",
        DEMO_ATTACHMENT_ID,
        "--out",
        str(output),
        "--allow-egress",
        "--secrets-stdin",
    ]


def test_graph_cli_passes_explicit_config_and_stdin_to_mocked_orchestration(
    tmp_path, monkeypatch, capsys
):
    from mail_triage import connector_cli

    config = tmp_path / "config.json"
    config.write_text(demo_settings().model_dump_json())
    secrets = {name: DEMO_TOKEN for name in ExplicitCredentials.model_fields}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(secrets)))

    async def local_only(settings, values, **kwargs):
        assert kwargs.pop("allow_egress") is True
        assert values.graph_token.get_secret_value() == DEMO_TOKEN
        return await ingest_graph_case(
            settings, values, inner=demo_transport(FIXTURE.read_bytes(), []), **kwargs
        )

    monkeypatch.setattr(connector_cli, "ingest_graph_case", local_only)
    assert main(graph_args(config, tmp_path / "case")) == 0
    assert json.loads(capsys.readouterr().out)["execution_mode"] == "MOCK"


@pytest.mark.parametrize(
    "bad", ["not-json", '{"graph":{},"graph":{}}', '{"graph":{"token":"private"}}', "[" * 1100]
)
def test_config_errors_are_sanitized_before_reading_secrets(tmp_path, monkeypatch, capsys, bad):
    config = tmp_path / "config.json"
    config.write_text(bad)

    class Unreadable:
        def read(self, count):
            raise AssertionError("Must validate config before requesting secret input")

    monkeypatch.setattr("sys.stdin", Unreadable())
    assert main(graph_args(config, tmp_path / "case")) == 2
    assert json.loads(capsys.readouterr().err) == {"error": "configuration_rejected"}


@pytest.mark.parametrize(
    "bad",
    [
        "not-json-private",
        "x" * 17000,
        '{"graph_token": "private", "unknown":"private"}',
        '{"graph_token":"private","graph_token":"private2"}',
    ],
)
def test_stdin_secrets_invalid_oversized_or_duplicate_rejected_without_echo(
    tmp_path, monkeypatch, capsys, bad
):
    config = tmp_path / "config.json"
    config.write_text(demo_settings().model_dump_json())
    monkeypatch.setattr("sys.stdin", io.StringIO(bad))
    assert main(graph_args(config, tmp_path / "case")) == 2
    assert json.loads(capsys.readouterr().err) == {"error": "credentials_rejected"}


def test_live_cli_requires_both_opt_in_flags_without_reading_config(tmp_path):
    args = graph_args(tmp_path / "missing.json", tmp_path / "case")
    with pytest.raises(SystemExit) as exc:
        main(args[:-2])
    assert exc.value.code == 2


def polling_settings(*, max_polls=3):
    settings = demo_settings(poll_assemblyline=True)
    return settings.model_copy(
        update={
            "assemblyline": settings.assemblyline.model_copy(
                update={
                    "polling": PollingPolicy(
                        enabled=True, max_polls=max_polls, deadline_seconds=5, interval_seconds=1
                    )
                }
            )
        }
    )


def test_polling_cli_demo_nine_mock_exchanges_with_real_interval_and_no_probability(
    tmp_path, capsys
):
    from datetime import datetime

    output = tmp_path / "case"
    assert main(["connect-demo", "--assemblyline-poll", "--out", str(output)]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["assemblyline_analysis"] == "COMPLETED"
    records = json.loads((output / "mock-requests.json").read_text())
    assert len(records) == 9
    checks = [item for item in records if "/is_completed/" in item["path"]]
    assert len(checks) == 2
    assert (
        datetime.fromisoformat(checks[1]["requested_at"])
        - datetime.fromisoformat(checks[0]["requested_at"])
    ).total_seconds() >= 0.99
    assert len([item for item in records if item["path"] == "/api/v4/submit/"]) == 1
    analysis = json.loads((output / "assemblyline-analysis.json").read_text())
    assert analysis["execution_mode"] == "MOCK"
    assert analysis["analysis"]["raw_max_score"] == 350
    assert len(analysis["requests"]) == 3
    assert all(item["response_sha256"] for item in analysis["requests"])
    report = Report.model_validate_json((output / "report.json").read_bytes())
    assert (
        report.authentication.spf.status == report.reputation.gateway_spam_rate.status == "UNKNOWN"
    )
    assert any(
        "neither a phishing probability" in value
        for value in report.reputation.assemblyline.observations
    )


def test_pending_then_get_only_resume_preserves_receipt_bytes_and_each_run_provenance(tmp_path):
    case = tmp_path / "case"
    calls = []
    settings = polling_settings(max_polls=1)
    inner = demo_transport(FIXTURE.read_bytes(), calls)
    first = execute(case, settings=settings, inner=inner)
    assert first.status == "PARTIAL"
    assert first.assemblyline.status == "OBSERVED"
    assert first.assemblyline_analysis.status == "TIMED_OUT"
    assert first.assemblyline_analysis.reason == "poll_limit_reached"
    receipt = (case / "assemblyline-submission.json").read_bytes()
    before = (case / "original.eml").read_bytes()
    assert len(list(case.glob("assemblyline-readback-*.json"))) == 1
    offset = len(calls)
    resumed = asyncio.run(resume_assemblyline_case(settings, credentials(), case=case, inner=inner))
    assert resumed.status == "COMPLETED"
    assert len(calls[offset:]) == 2
    assert all(item["method"] == "GET" for item in calls[offset:])
    assert (case / "assemblyline-submission.json").read_bytes() == receipt
    assert (case / "original.eml").read_bytes() == before
    assert len(list(case.glob("assemblyline-readback-*.json"))) == 2
    assert json.loads((case / "connectors.json").read_text())["status"] == "COMPLETED"


@pytest.mark.parametrize("changed", ["original", "pin", "mode", "symlink"])
def test_readback_identity_mismatch_rejected_before_network(tmp_path, changed):
    case = tmp_path / "case"
    execute(case)
    settings = polling_settings()
    selected_case = case
    if changed == "original":
        (case / "original.eml").write_bytes(FIXTURE.read_bytes() + b"modified")
    elif changed == "pin":
        endpoint = settings.assemblyline.endpoint.model_copy(update={"pinned_ip": "192.0.2.21"})
        settings = settings.model_copy(
            update={"assemblyline": settings.assemblyline.model_copy(update={"endpoint": endpoint})}
        )
    elif changed == "mode":
        value = json.loads((case / "assemblyline-submission.json").read_bytes())
        value["execution_mode"] = "CONFIGURED"
        (case / "assemblyline-submission.json").write_text(json.dumps(value))
    else:
        selected_case = tmp_path / "link"
        selected_case.symlink_to(case, target_is_directory=True)
    calls = []
    with pytest.raises(ConnectorError, match="identity_mismatch|case_rejected"):
        asyncio.run(
            resume_assemblyline_case(
                settings,
                credentials(),
                case=selected_case,
                inner=demo_transport(FIXTURE.read_bytes(), calls),
            )
        )
    assert calls == []


def test_explicit_poll_cancel_retains_receipt_and_skips_later_posts(tmp_path, monkeypatch, capsys):
    calls = []
    normal = demo_transport(FIXTURE.read_bytes(), calls)
    case = tmp_path / "case"

    async def run():
        cancel = asyncio.Event()

        async def handler(request):
            if "/is_completed/" in request.url.path:
                assert (case / "assemblyline-submission.json").exists()
                cancel.set()
            return await normal.handle_async_request(request)

        return await ingest_graph_case(
            polling_settings(),
            credentials(),
            message_id=DEMO_MESSAGE_ID,
            attachment_id=DEMO_ATTACHMENT_ID,
            output=case,
            inner=httpx.MockTransport(handler),
            cancel=cancel,
        )

    result = asyncio.run(run())
    assert result.status == "PARTIAL"
    assert result.assemblyline_analysis.status == "CANCELLED"
    assert result.sublime.status == result.model.status == "NOT_RUN"
    assert len([item for item in calls if item["method"] == "POST"]) == 1
    assert (case / "assemblyline-analysis.json").exists()
    from mail_triage import connector_cli

    async def cancelled_demo(*args, **kwargs):
        return result

    monkeypatch.setattr(connector_cli, "run_demo", cancelled_demo)
    assert main(["connect-demo", "--out", str(tmp_path / "unused")]) == 130
    assert json.loads(capsys.readouterr().out)["cancelled"] is True
    # GET-only recovery cannot pretend skipped downstream stages were completed.
    resumed = asyncio.run(
        resume_assemblyline_case(
            polling_settings(),
            credentials(),
            case=case,
            inner=demo_transport(FIXTURE.read_bytes(), calls),
        )
    )
    assert resumed.status == "COMPLETED"
    assert json.loads((case / "connectors.json").read_text())["status"] == "PARTIAL"


def test_task_cancel_during_readback_preserves_receipt_for_get_only_recovery(tmp_path):
    case = tmp_path / "case"
    calls = []
    normal = demo_transport(FIXTURE.read_bytes(), calls)

    async def run():
        entered = asyncio.Event()

        async def handler(request):
            if "/is_completed/" in request.url.path:
                assert (case / "assemblyline-submission.json").exists()
                entered.set()
                await asyncio.Event().wait()
            return await normal.handle_async_request(request)

        task = asyncio.create_task(
            ingest_graph_case(
                polling_settings(),
                credentials(),
                message_id=DEMO_MESSAGE_ID,
                attachment_id=DEMO_ATTACHMENT_ID,
                output=case,
                inner=httpx.MockTransport(handler),
            )
        )
        await asyncio.wait_for(entered.wait(), timeout=2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    assert len([item for item in calls if item["method"] == "POST"]) == 1
    assert not (case / "connectors.json").exists()
    report = Report.model_validate_json((case / "report.json").read_bytes())
    assert report.reputation.assemblyline.status == "OBSERVED"
    resumed_calls = []
    resumed = asyncio.run(
        resume_assemblyline_case(
            polling_settings(),
            credentials(),
            case=case,
            inner=demo_transport(FIXTURE.read_bytes(), resumed_calls),
        )
    )
    assert resumed.status == "COMPLETED"
    assert all(item["method"] == "GET" for item in resumed_calls)


def test_readback_cli_consumes_only_explicit_al_key_and_never_posts(tmp_path, monkeypatch, capsys):
    from mail_triage import connector_cli

    case = tmp_path / "case"
    execute(case)
    config = tmp_path / "config.json"
    config.write_text(polling_settings().model_dump_json())
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"assemblyline_key": DEMO_TOKEN})))
    calls = []

    async def local_only(settings, values, **kwargs):
        assert kwargs.pop("allow_egress") is True
        assert values.graph_token is None
        return await resume_assemblyline_case(
            settings, values, inner=demo_transport(FIXTURE.read_bytes(), calls), **kwargs
        )

    monkeypatch.setattr(connector_cli, "resume_assemblyline_case", local_only)
    assert (
        main(
            [
                "assemblyline-readback",
                "--config",
                str(config),
                "--case",
                str(case),
                "--allow-egress",
                "--secrets-stdin",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["status"] == "COMPLETED"
    assert len(calls) == 3 and all(item["method"] == "GET" for item in calls)


def test_cancellation_after_sublime_dispatch_prevents_model_post(tmp_path):
    calls = []
    normal = demo_transport(FIXTURE.read_bytes(), calls)

    async def run():
        cancel = asyncio.Event()

        async def handler(request):
            response = await normal.handle_async_request(request)
            if "/is_completed/" in request.url.path:
                return httpx.Response(
                    200,
                    json={"api_status_code": 200, "api_error_message": "", "api_response": True},
                )
            if request.headers["host"] == "sublime.example.invalid":
                cancel.set()
            return response

        return await ingest_graph_case(
            polling_settings(),
            credentials(),
            message_id=DEMO_MESSAGE_ID,
            attachment_id=DEMO_ATTACHMENT_ID,
            output=tmp_path / "case",
            inner=httpx.MockTransport(handler),
            cancel=cancel,
        )

    result = asyncio.run(run())
    assert result.assemblyline_analysis.status == "COMPLETED"
    assert result.sublime.status == "OBSERVED"
    assert result.model.status == "NOT_RUN"
    assert result.status == "PARTIAL"
    assert not any(item["logical_host"] == "model.example.invalid" for item in calls)


def test_ingest_cancel_aborts_inflight_graph_get_before_any_case(tmp_path: Path) -> None:
    async def scenario() -> None:
        cancel = asyncio.Event()
        started = asyncio.Event()
        stopped = asyncio.Event()
        calls: list[str] = []
        normal = demo_transport(FIXTURE.read_bytes(), [])

        async def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request.url.path)
            if len(calls) == 1:
                started.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    stopped.set()
            return await normal.handle_async_request(request)

        task = asyncio.create_task(
            ingest_graph_case(
                demo_settings(),
                credentials(),
                message_id=DEMO_MESSAGE_ID,
                attachment_id=DEMO_ATTACHMENT_ID,
                output=tmp_path / "case",
                inner=httpx.MockTransport(handler),
                cancel=cancel,
            )
        )
        await asyncio.wait_for(started.wait(), timeout=2)
        cancel.set()
        with pytest.raises(ConnectorError, match="^cancelled$"):
            await asyncio.wait_for(task, timeout=2)
        assert stopped.is_set()
        assert len(calls) == 1
        assert not (tmp_path / "case").exists()

    asyncio.run(scenario())


def test_sigint_during_polling_run_aborts_inflight_graph_get(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started = asyncio.Event()
    stopped = asyncio.Event()
    calls: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()
        return httpx.Response(500)

    real_build = graph_ingest.build_client

    def build_client(
        policy: EndpointPolicy,
        routes: set[tuple[str, str]],
        inner: httpx.AsyncBaseTransport | None = None,
    ) -> httpx.AsyncClient:
        return real_build(policy, routes, inner or httpx.MockTransport(handler))

    monkeypatch.setattr(graph_ingest, "build_client", build_client)
    args = argparse.Namespace(
        command="graph-ingest",
        message_id=DEMO_MESSAGE_ID,
        attachment_id=DEMO_ATTACHMENT_ID,
        out=tmp_path / "case",
    )

    async def run() -> None:
        task = asyncio.create_task(
            connector_cli._configured(args, polling_settings(), credentials())
        )
        await asyncio.wait_for(started.wait(), timeout=2)
        os.kill(os.getpid(), signal.SIGINT)
        with pytest.raises(ConnectorError, match="^cancelled$"):
            await asyncio.wait_for(task, timeout=2)

    asyncio.run(run())
    assert stopped.is_set()
    assert len(calls) == 1
    assert not args.out.exists()


def test_concurrent_readbacks_do_not_interleave_shared_snapshots(tmp_path: Path) -> None:
    case = tmp_path / "case"
    execute(case)
    original = FIXTURE.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    active = 0
    peak = 0
    guard = threading.Lock()
    scores: dict[int, int] = {}

    def transport() -> httpx.MockTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal active, peak
            if "/is_completed/" in request.url.path:
                with guard:
                    active += 1
                    peak = max(peak, active)
                    ident = threading.get_ident()
                    scores.setdefault(ident, 100 + len(scores))
                try:
                    await asyncio.sleep(0.2)
                finally:
                    with guard:
                        active -= 1
                return httpx.Response(
                    200,
                    json={"api_status_code": 200, "api_error_message": "", "api_response": True},
                )
            if "/full/" in request.url.path:
                with guard:
                    score = scores[threading.get_ident()]
                return httpx.Response(
                    200,
                    json={
                        "api_status_code": 200,
                        "api_error_message": "",
                        "api_response": {
                            "sid": "synthetic-submission",
                            "state": "completed",
                            "max_score": score,
                            "file_count": 1,
                            "error_count": 0,
                            "files": [{"sha256": digest}],
                            "results": {
                                "synthetic-result": {
                                    "partial": False,
                                    "response": {"service_name": "SyntheticStatic"},
                                }
                            },
                            "errors": {},
                            "missing_result_keys": [],
                            "missing_error_keys": [],
                            "missing_file_keys": [],
                        },
                    },
                )
            raise AssertionError(request.url.path)

        return httpx.MockTransport(handler)

    errors: list[Exception] = []

    def run() -> None:
        try:
            asyncio.run(
                resume_assemblyline_case(
                    polling_settings(max_polls=1),
                    credentials(),
                    case=case,
                    inner=transport(),
                )
            )
        except Exception as exc:
            errors.append(exc)

    workers = [threading.Thread(target=run) for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=8)
    assert errors == []
    assert all(not worker.is_alive() for worker in workers)
    assert peak == 1
    analysis = json.loads((case / "assemblyline-analysis.json").read_text())
    connectors = json.loads((case / "connectors.json").read_text())
    report = json.loads((case / "report.json").read_text())
    score = analysis["analysis"]["raw_max_score"]
    assert connectors["assemblyline_analysis"]["analysis"]["raw_max_score"] == score
    observations = report["reputation"]["assemblyline"]["observations"]
    assert any(f"Raw external max_score: {score}" in item for item in observations)
    histories = list(case.glob("assemblyline-readback-*.json"))
    assert len(histories) == 2
    snapshot = (case / "assemblyline-analysis.json").read_bytes()
    assert snapshot in {path.read_bytes() for path in histories}
    assert {json.loads(path.read_text())["analysis"]["raw_max_score"] for path in histories} == set(
        scores.values()
    )


def test_readback_uses_the_shared_report_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = tmp_path / "case"
    execute(case)
    monkeypatch.setattr("mail_triage.reporting.MAX_REPORT_BYTES", 128)
    calls: list[dict[str, object]] = []
    with pytest.raises(ConnectorError, match="saved_case_rejected"):
        asyncio.run(
            resume_assemblyline_case(
                polling_settings(),
                credentials(),
                case=case,
                inner=demo_transport(FIXTURE.read_bytes(), calls),
            )
        )
    assert calls == []


def test_readback_publish_stays_on_the_locked_directory(tmp_path: Path) -> None:
    case = tmp_path / "case"
    execute(case)
    victim = tmp_path / "victim"
    victim.mkdir()
    original = tmp_path / "original-inode"
    digest = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()

    def transport() -> httpx.MockTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if "/is_completed/" in request.url.path:
                os.rename(case, original)
                os.symlink(victim, case)
                return httpx.Response(
                    200,
                    json={"api_status_code": 200, "api_error_message": "", "api_response": True},
                )
            if "/full/" in request.url.path:
                return httpx.Response(
                    200,
                    json={
                        "api_status_code": 200,
                        "api_error_message": "",
                        "api_response": {
                            "sid": "synthetic-submission",
                            "state": "completed",
                            "max_score": 7,
                            "file_count": 1,
                            "error_count": 0,
                            "files": [{"sha256": digest}],
                            "results": {
                                "synthetic-result": {
                                    "partial": False,
                                    "response": {"service_name": "SyntheticStatic"},
                                }
                            },
                            "errors": {},
                            "missing_result_keys": [],
                            "missing_error_keys": [],
                            "missing_file_keys": [],
                        },
                    },
                )
            raise AssertionError(request.url.path)

        return httpx.MockTransport(handler)

    result = asyncio.run(
        resume_assemblyline_case(
            polling_settings(max_polls=1),
            credentials(),
            case=case,
            inner=transport(),
        )
    )
    assert result.analysis is not None and result.analysis.raw_max_score == 7
    assert list(victim.iterdir()) == []
    saved = json.loads((original / "assemblyline-analysis.json").read_text())
    report = json.loads((original / "report.json").read_text())
    connectors = json.loads((original / "connectors.json").read_text())
    assert saved["analysis"]["raw_max_score"] == 7
    assert connectors["assemblyline_analysis"]["analysis"]["raw_max_score"] == 7
    observations = report["reputation"]["assemblyline"]["observations"]
    assert any("Raw external max_score: 7" in item for item in observations)


def test_ingest_snapshot_matches_a_concurrent_readback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "case"
    settings = polling_settings(max_polls=1)
    entered = asyncio.Event()
    release = asyncio.Event()
    readback_http = asyncio.Event()
    real_analyze = SublimeAdapter.analyze

    async def slow_analyze(self: SublimeAdapter, *args: object, **kwargs: object) -> object:
        entered.set()
        await release.wait()
        return await real_analyze(self, *args, **kwargs)

    monkeypatch.setattr(SublimeAdapter, "analyze", slow_analyze)
    digest = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()

    def transport() -> httpx.MockTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if "/is_completed/" in request.url.path:
                readback_http.set()
                return httpx.Response(
                    200,
                    json={"api_status_code": 200, "api_error_message": "", "api_response": True},
                )
            if "/full/" in request.url.path:
                return httpx.Response(
                    200,
                    json={
                        "api_status_code": 200,
                        "api_error_message": "",
                        "api_response": {
                            "sid": "synthetic-submission",
                            "state": "completed",
                            "max_score": 999,
                            "file_count": 1,
                            "error_count": 0,
                            "files": [{"sha256": digest}],
                            "results": {
                                "synthetic-result": {
                                    "partial": False,
                                    "response": {"service_name": "SyntheticStatic"},
                                }
                            },
                            "errors": {},
                            "missing_result_keys": [],
                            "missing_error_keys": [],
                            "missing_file_keys": [],
                        },
                    },
                )
            raise AssertionError(request.url.path)

        return httpx.MockTransport(handler)

    async def scenario() -> None:
        ingest = asyncio.create_task(
            ingest_graph_case(
                settings,
                credentials(),
                message_id=DEMO_MESSAGE_ID,
                attachment_id=DEMO_ATTACHMENT_ID,
                output=output,
                inner=demo_transport(FIXTURE.read_bytes(), []),
            )
        )
        await asyncio.wait_for(entered.wait(), timeout=2)
        readback = asyncio.create_task(
            resume_assemblyline_case(settings, credentials(), case=output, inner=transport())
        )
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(readback_http.wait(), timeout=0.3)
        release.set()
        await ingest
        await readback

    asyncio.run(scenario())
    analysis = json.loads((output / "assemblyline-analysis.json").read_text())
    connectors = json.loads((output / "connectors.json").read_text())
    report = json.loads((output / "report.json").read_text())
    score = analysis["analysis"]["raw_max_score"]
    assert connectors["assemblyline_analysis"]["analysis"]["raw_max_score"] == score
    observations = report["reputation"]["assemblyline"]["observations"]
    assert any(f"Raw external max_score: {score}" in item for item in observations)
    assert report["reputation"]["sublime"]["status"] == connectors["sublime"]["status"]
    assert report["model_stages"]["pydantic_ai"]["status"] == connectors["model"]["status"]


def test_cancel_while_waiting_for_the_case_lock_returns(tmp_path: Path) -> None:
    case = tmp_path / "case"
    execute(case)
    started = asyncio.Event()

    def holding_transport() -> httpx.MockTransport:
        async def handler(request: httpx.Request) -> httpx.Response:
            if "/is_completed/" in request.url.path:
                started.set()
                await asyncio.sleep(1.0)
                return httpx.Response(
                    200,
                    json={"api_status_code": 200, "api_error_message": "", "api_response": False},
                )
            raise AssertionError(request.url.path)

        return httpx.MockTransport(handler)

    async def scenario() -> None:
        holder = asyncio.create_task(
            resume_assemblyline_case(
                polling_settings(max_polls=1),
                credentials(),
                case=case,
                inner=holding_transport(),
            )
        )
        await asyncio.wait_for(started.wait(), timeout=2)
        cancel = asyncio.Event()
        waiter = asyncio.create_task(
            resume_assemblyline_case(
                polling_settings(max_polls=1),
                credentials(),
                case=case,
                inner=httpx.MockTransport(lambda _request: httpx.Response(500)),
                cancel=cancel,
            )
        )
        await asyncio.sleep(0.05)
        cancel.set()
        with pytest.raises(ConnectorError, match="^cancelled$"):
            await asyncio.wait_for(waiter, timeout=0.4)
        await holder

    asyncio.run(scenario())


def test_readback_refuses_connectors_json_above_the_reader_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = tmp_path / "case"
    execute(case, settings=polling_settings(max_polls=1))
    saved = ConnectorRun.model_validate_json((case / "connectors.json").read_bytes())
    trimmed = (
        saved.model_copy(update={"assemblyline_analysis": None}).model_dump_json(indent=2) + "\n"
    ).encode()
    (case / "connectors.json").write_bytes(trimmed)
    before_analysis = (case / "assemblyline-analysis.json").read_bytes()
    histories = sorted(case.glob("assemblyline-readback-*.json"))
    assert len(trimmed) + 20 < MAX_CONNECTORS_BYTES
    monkeypatch.setattr("mail_triage.connections.MAX_CONNECTORS_BYTES", len(trimmed) + 20)
    with pytest.raises(ConnectorError, match="^connectors_too_large$"):
        asyncio.run(
            resume_assemblyline_case(
                polling_settings(max_polls=1),
                credentials(),
                case=case,
                inner=demo_transport(FIXTURE.read_bytes(), []),
            )
        )
    assert (case / "connectors.json").read_bytes() == trimmed
    assert (case / "assemblyline-analysis.json").read_bytes() == before_analysis
    assert sorted(case.glob("assemblyline-readback-*.json")) == histories


def test_submission_writer_uses_the_reader_ceiling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mail_triage.connections.MAX_SUBMISSION_BYTES", 32)
    output = tmp_path / "case"
    with pytest.raises(ConnectorError, match="^submission_too_large$"):
        execute(output, settings=polling_settings(max_polls=1))
    assert output.is_dir()
    assert not (output / "assemblyline-submission.json").exists()
    assert list(output.glob("assemblyline-readback-*.json")) == []


def _plant_journal(case: Path, entries: list[dict[str, object]]) -> None:
    (case / "publish-journal.json").write_text(json.dumps({"version": 1, "entries": entries}))


@pytest.mark.parametrize(
    "entries",
    [
        [{"name": "original.eml", "backup": None, "staged": None, "existed": False}],
        [{"name": "report.json", "backup": None, "staged": None, "existed": True}],
        [
            {
                "name": "report.json",
                "backup": ".backup-" + "ab" * 16,
                "staged": None,
                "existed": False,
            }
        ],
        [
            {
                "name": "report.json",
                "backup": ".backup-" + "ab" * 16,
                "staged": None,
                "existed": True,
            },
            {
                "name": "report.json",
                "backup": ".backup-" + "cd" * 16,
                "staged": None,
                "existed": True,
            },
        ],
    ],
)
def test_corrupt_journal_does_not_change_case_files(
    tmp_path: Path, entries: list[dict[str, object]]
) -> None:
    case = tmp_path / "case"
    execute(case)
    original = (case / "original.eml").read_bytes()
    report = (case / "report.json").read_bytes()
    _plant_journal(case, entries)
    with pytest.raises(ConnectorError, match="^case_rejected$"):
        asyncio.run(
            resume_assemblyline_case(
                polling_settings(max_polls=1),
                credentials(),
                case=case,
                inner=demo_transport(FIXTURE.read_bytes(), []),
            )
        )
    assert (case / "original.eml").read_bytes() == original
    assert (case / "report.json").read_bytes() == report
    assert (case / "publish-journal.json").is_file()


def test_backup_links_are_synced_before_live_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[tuple[str, object]] = []
    case = tmp_path / "case"
    real_link = os.link
    real_rename = os.rename
    real_fsync = os.fsync

    def in_case(descriptor: int | None) -> bool:
        if descriptor is None or not case.exists():
            return False
        current = os.fstat(descriptor)
        expected = case.stat()
        return (current.st_dev, current.st_ino) == (expected.st_dev, expected.st_ino)

    def link(
        src: str | os.PathLike[str],
        dst: str | os.PathLike[str],
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> None:
        if in_case(src_dir_fd) and in_case(dst_dir_fd):
            events.append(("link", os.fsdecode(src)))
        real_link(
            src,
            dst,
            src_dir_fd=src_dir_fd,
            dst_dir_fd=dst_dir_fd,
            follow_symlinks=follow_symlinks,
        )

    def rename(
        src: str | os.PathLike[str],
        dst: str | os.PathLike[str],
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if in_case(dst_dir_fd):
            events.append(("rename", os.fsdecode(dst)))
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def fsync(descriptor: int) -> None:
        if in_case(descriptor):
            events.append(("fsync", True))
        real_fsync(descriptor)

    monkeypatch.setattr(os, "link", link)
    monkeypatch.setattr(os, "rename", rename)
    monkeypatch.setattr(os, "fsync", fsync)
    execute(case)
    events.clear()
    asyncio.run(
        resume_assemblyline_case(
            polling_settings(max_polls=1),
            credentials(),
            case=case,
            inner=demo_transport(FIXTURE.read_bytes(), []),
        )
    )
    linked = {name for kind, name in events if kind == "link"}
    live = next(
        index for index, event in enumerate(events) if event[0] == "rename" and event[1] in linked
    )
    links = [index for index, event in enumerate(events) if event[0] == "link"]
    assert {".report-current", "report.json", "report.html"} <= linked
    assert links and max(links) < live
    assert any(
        event[0] == "fsync" and event[1] and max(links) < index < live
        for index, event in enumerate(events)
    )


def test_readback_restores_report_removed_by_an_interrupted_publish(tmp_path: Path) -> None:
    case = tmp_path / "case"
    execute(case)
    original = (case / "report.json").read_bytes()
    backup = ".backup-" + "ab" * 16
    os.rename(case / "report.json", case / backup)
    (case / "publish-journal.json").write_text(
        json.dumps(
            {
                "version": 1,
                "entries": [
                    {
                        "name": "report.json",
                        "backup": backup,
                        "staged": None,
                        "existed": True,
                    }
                ],
            }
        )
    )
    assert not (case / "report.json").exists()
    resumed = asyncio.run(
        resume_assemblyline_case(
            polling_settings(max_polls=1),
            credentials(),
            case=case,
            inner=demo_transport(FIXTURE.read_bytes(), []),
        )
    )
    assert resumed.status in {"COMPLETED", "TIMED_OUT", "PARTIAL"}
    restored = (case / "report.json").read_bytes()
    assert (
        original in {restored}
        or json.loads(restored)["provenance"]["sha256"]
        == json.loads(original)["provenance"]["sha256"]
    )
    assert not (case / "publish-journal.json").exists()
    assert not (case / backup).exists()


def test_recovery_renames_backup_over_the_live_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = tmp_path / "case"
    execute(case)
    original_json = (case / "report.json").read_bytes()
    original_html = (case / "report.html").read_bytes()
    (case / "report.json").write_bytes(original_json + b"\n")
    (case / "report.html").write_bytes(original_html + b"\n")
    backup_json = ".backup-" + "ab" * 16
    backup_html = ".backup-" + "cd" * 16
    (case / backup_json).write_bytes(original_json)
    (case / backup_html).write_bytes(original_html)
    (case / "publish-journal.json").write_text(
        json.dumps(
            {
                "version": 1,
                "entries": [
                    {
                        "name": "report.json",
                        "backup": backup_json,
                        "staged": None,
                        "existed": True,
                    },
                    {
                        "name": "report.html",
                        "backup": backup_html,
                        "staged": None,
                        "existed": True,
                    },
                ],
            }
        )
    )
    removed: list[str] = []
    present: list[bool] = []
    real_unlink = os.unlink
    real_rename = os.rename

    def unlink(path: str | os.PathLike[str], *, dir_fd: int | None = None) -> None:
        name = os.fsdecode(path)
        if name in {"report.json", "report.html"}:
            removed.append(name)
        if dir_fd is None:
            real_unlink(path)
        else:
            real_unlink(path, dir_fd=dir_fd)

    def rename(
        src: str | os.PathLike[str],
        dst: str | os.PathLike[str],
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        src_name = os.fsdecode(src)
        dst_name = os.fsdecode(dst)
        if dst_name in {"report.json", "report.html"} and dst_dir_fd is not None:
            try:
                os.stat(dst, dir_fd=dst_dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                if src_name.startswith(".backup-"):
                    present.append(False)
            else:
                present.append(True)
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "unlink", unlink)
    monkeypatch.setattr(os, "rename", rename)
    asyncio.run(
        resume_assemblyline_case(
            polling_settings(max_polls=1),
            credentials(),
            case=case,
            inner=demo_transport(FIXTURE.read_bytes(), []),
        )
    )
    assert removed == []
    assert present and all(present)
    assert (case / "report.json").is_file()
    assert (case / "report.html").is_file()


def test_rollback_restores_the_report_pointer_before_dropping_the_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mail_triage import connections

    case = tmp_path / "case"
    execute(case)
    old_json = (case / "report.json").read_bytes()
    old_html = (case / "report.html").read_bytes()
    old_connectors = (case / "connectors.json").read_bytes()
    old_view = (case / "report-view").read_text().strip()
    new_name = ".report-" + "ab" * 16
    (case / new_name).mkdir(mode=0o700)
    (case / new_name / "report.json").write_bytes(old_json + b"\n")
    (case / new_name / "report.html").write_bytes(old_html + b"\n")
    (case / ".report-current").unlink()
    (case / ".report-current").symlink_to(new_name)
    (case / "report-view").write_text(new_name + "\n")
    (case / "connectors.json").write_bytes(old_connectors + b"\n")
    backup_view = ".backup-" + "11" * 16
    backup_connectors = ".backup-" + "22" * 16
    (case / backup_view).write_text(old_view + "\n")
    (case / backup_connectors).write_bytes(old_connectors)
    (case / "publish-journal.json").write_text(
        json.dumps(
            {
                "version": 1,
                "entries": [
                    {
                        "name": "report-view",
                        "backup": backup_view,
                        "staged": None,
                        "existed": True,
                    },
                    {
                        "name": "connectors.json",
                        "backup": backup_connectors,
                        "staged": None,
                        "existed": True,
                    },
                ],
            }
        )
    )
    real_unlink = os.unlink

    def unlink(path: str | os.PathLike[str], *, dir_fd: int | None = None) -> None:
        name = os.fsdecode(path)
        if dir_fd is None:
            real_unlink(path)
        else:
            real_unlink(path, dir_fd=dir_fd)
        if name == "publish-journal.json":
            raise OSError(errno.EIO, "after-journal")

    monkeypatch.setattr(os, "unlink", unlink)
    descriptor = os.open(case, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(OSError, match="after-journal"):
            connections._recover_publish(descriptor)
        monkeypatch.setattr(os, "unlink", real_unlink)
        connections._recover_publish(descriptor)
    finally:
        os.close(descriptor)
    assert (case / "report.json").read_bytes() == old_json
    assert (case / "report.html").read_bytes() == old_html
    assert (case / "connectors.json").read_bytes() == old_connectors


@pytest.mark.parametrize("interruption", ["first-link", "second-link", "journal"])
def test_legacy_report_migration_rolls_back_public_files_and_pointer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interruption: str
) -> None:
    from mail_triage import connections, reporting

    case = tmp_path / "case"
    case.mkdir()
    old = {"report.json": b"old json", "report.html": b"old html", "connectors.json": b"old"}
    new = {"report.json": b"new json", "report.html": b"new html", "connectors.json": b"new"}
    for name, contents in old.items():
        (case / name).write_bytes(contents)
    (case / "original.eml").write_bytes(b"original")
    real_rename = os.rename
    real_unlink = os.unlink
    interrupted = False

    def rename(
        src: str | os.PathLike[str],
        dst: str | os.PathLike[str],
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal interrupted
        target = {"first-link": "report.json", "second-link": "report.html"}.get(interruption)
        if (
            not interrupted
            and os.fsdecode(src).startswith(".report-public-")
            and os.fsdecode(dst) == target
        ):
            interrupted = True
            raise OSError(errno.EIO, "legacy migration interrupted")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def unlink(path: str | os.PathLike[str], *, dir_fd: int | None = None) -> None:
        nonlocal interrupted
        if (
            not interrupted
            and interruption == "journal"
            and os.fsdecode(path) == "publish-journal.json"
        ):
            interrupted = True
            raise OSError(errno.EIO, "legacy migration interrupted")
        real_unlink(path, dir_fd=dir_fd)

    descriptor = os.open(case, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with monkeypatch.context() as scoped:
            scoped.setattr(os, "rename", rename)
            scoped.setattr(os, "unlink", unlink)
            with pytest.raises(OSError, match="legacy migration interrupted"):
                connections._publish(descriptor, list(new.items()))
        assert interrupted
        connections._recover_publish(descriptor)
        connections._recover_publish(descriptor)
        assert not (case / ".report-current").is_symlink()
        assert not (case / "report-view").exists()
        assert not (case / "publish-journal.json").exists()
        for name, contents in old.items():
            assert not (case / name).is_symlink()
            assert (case / name).read_bytes() == contents
        for name in ("report.json", "report.html"):
            assert reporting.read_case_report_file(descriptor, name, 1024) == old[name]
        assert (case / "original.eml").read_bytes() == b"original"
        connections._publish(descriptor, list(new.items()))
        for name, contents in new.items():
            assert (case / name).read_bytes() == contents
    finally:
        os.close(descriptor)


def test_readback_updates_legacy_public_report_files(tmp_path: Path) -> None:
    case = tmp_path / "case"
    execute(case)
    old_json = (case / "report.json").read_bytes()
    old_html = (case / "report.html").read_bytes()
    for name in ("report.json", "report.html"):
        payload = (case / name).read_bytes()
        (case / name).unlink()
        (case / name).write_bytes(payload)
    for child in list(case.iterdir()):
        if child.name == "report-view" or child.name.startswith(".report"):
            if child.is_dir() and not child.is_symlink():
                for nested in child.iterdir():
                    nested.unlink()
                child.rmdir()
            else:
                child.unlink()
    asyncio.run(
        resume_assemblyline_case(
            polling_settings(max_polls=1),
            credentials(),
            case=case,
            inner=demo_transport(FIXTURE.read_bytes(), []),
        )
    )
    refreshed_json = (case / "report.json").read_bytes()
    refreshed_html = (case / "report.html").read_bytes()
    assert refreshed_json != old_json
    assert refreshed_html != old_html
    report = Report.model_validate_json(refreshed_json)
    assert report.reputation.assemblyline.reason.encode() in refreshed_html


def test_interrupted_report_pair_stays_one_generation_for_readers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mail_triage.reporting import read_report, read_report_html

    case = tmp_path / "case"
    execute(case)
    before = read_report(case / "report.json")
    saw_json = False
    real_rename = os.rename

    def rename(
        src: str | os.PathLike[str],
        dst: str | os.PathLike[str],
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal saw_json
        destination = os.fsdecode(dst)
        if destination == "report.json":
            saw_json = True
        if destination == "report.html" and saw_json:
            raise OSError(errno.EIO, "between-reports")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "rename", rename)
    try:
        asyncio.run(
            resume_assemblyline_case(
                polling_settings(max_polls=1),
                credentials(),
                case=case,
                inner=demo_transport(FIXTURE.read_bytes(), []),
            )
        )
    except OSError as exc:
        if exc.errno != errno.EIO:
            raise
    report = read_report(case / "report.json")
    html = read_report_html(case / "report.json")
    opened = (case / "report.html").read_text()
    assert report.reputation.assemblyline.reason in html
    assert report.reputation.assemblyline.reason in opened
    assert html == opened
    if report.provenance.sha256 == before.provenance.sha256:
        assert report.reputation.assemblyline.reason == before.reputation.assemblyline.reason


def test_readback_does_not_delete_backups_outside_a_case(tmp_path: Path) -> None:
    unrelated = tmp_path / "notes"
    unrelated.mkdir()
    backup = unrelated / (".backup-" + "ab" * 16)
    backup.write_bytes(b"keep-unrelated-backup")
    with pytest.raises(ConnectorError, match="^case_rejected$"):
        asyncio.run(
            resume_assemblyline_case(
                polling_settings(max_polls=1),
                credentials(),
                case=unrelated,
                inner=demo_transport(FIXTURE.read_bytes(), []),
            )
        )
    assert backup.read_bytes() == b"keep-unrelated-backup"


def test_orphan_backup_is_removed_when_no_journal_remains(tmp_path: Path) -> None:
    case = tmp_path / "case"
    execute(case)
    backup = case / (".backup-" + "ef" * 16)
    backup.write_bytes(b"orphan-backup")
    asyncio.run(
        resume_assemblyline_case(
            polling_settings(max_polls=1),
            credentials(),
            case=case,
            inner=demo_transport(FIXTURE.read_bytes(), []),
        )
    )
    assert not backup.exists()
    assert (case / "report.json").is_file()
    assert (case / "report.html").is_file()
    assert list(case.glob(".backup-*")) == []


def test_readback_keeps_a_cancelled_successful_review_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mail_triage import connections
    from mail_triage.model_adapter import configured_review as real_review

    cancel = asyncio.Event()

    async def review(*args: object, **kwargs: object) -> object:
        result = await real_review(*args, **kwargs)
        cancel.set()
        return result

    monkeypatch.setattr(connections, "configured_review", review)
    output = tmp_path / "case"
    result = asyncio.run(
        ingest_graph_case(
            demo_settings(),
            credentials(),
            message_id=DEMO_MESSAGE_ID,
            attachment_id=DEMO_ATTACHMENT_ID,
            output=output,
            inner=demo_transport(FIXTURE.read_bytes(), []),
            cancel=cancel,
        )
    )
    assert result.cancelled is True
    assert result.status == "PARTIAL"
    assert result.model.status == "OBSERVED"
    calls: list[dict[str, object]] = [
        {"path": "/api/v4/submission/is_completed/synthetic-submission/"}
    ]
    analysis = asyncio.run(
        resume_assemblyline_case(
            polling_settings(),
            credentials(),
            case=output,
            inner=demo_transport(FIXTURE.read_bytes(), calls),
        )
    )
    assert analysis.status == "COMPLETED"
    saved = ConnectorRun.model_validate_json((output / "connectors.json").read_bytes())
    assert saved.cancelled is True
    assert saved.status == "PARTIAL"
    assert saved.model.status == "OBSERVED"


def _snapshot(directory: int) -> tuple[bytes, bytes]:
    from mail_triage.reporting import read_case_report_file

    limit = 8 * 1024 * 1024
    return (
        read_case_report_file(directory, "report.json", limit),
        read_case_report_file(directory, "report.html", limit),
    )


@pytest.mark.parametrize("interrupt", ["journal", "fsync", "backup"])
def test_publish_interruption_keeps_report_files_on_one_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interrupt: str
) -> None:
    from mail_triage import connections

    case = tmp_path / "case"
    execute(case)
    original_json = (case / "report.json").read_bytes()
    original_html = (case / "report.html").read_bytes()
    real_unlink = os.unlink
    real_fsync = os.fsync
    real_recover = connections._recover_publish
    state: dict[str, object] = {"journal_unlinked": False, "capture": False, "seen": None}

    def unlink(path: str | os.PathLike[str], *, dir_fd: int | None = None) -> None:
        name = os.fsdecode(path)
        if state["capture"] is False and name == "publish-journal.json" and interrupt == "journal":
            raise OSError(errno.EIO, "interrupt-journal")
        if state["capture"] is False and name.startswith(".backup-") and interrupt == "backup":
            raise KeyboardInterrupt("interrupt-backup")
        if dir_fd is None:
            real_unlink(path)
        else:
            real_unlink(path, dir_fd=dir_fd)
        if name == "publish-journal.json":
            state["journal_unlinked"] = True

    def fsync(descriptor: int) -> None:
        real_fsync(descriptor)
        if state["capture"] is False and state["journal_unlinked"] and interrupt == "fsync":
            state["journal_unlinked"] = False
            raise OSError(errno.EIO, "interrupt-fsync")

    def recover(directory: int) -> None:
        real_recover(directory)
        if state["capture"] and state["seen"] is None:
            state["seen"] = _snapshot(directory)
            raise ConnectorError("stop")

    monkeypatch.setattr(os, "unlink", unlink)
    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(connections, "_recover_publish", recover)
    interruption = KeyboardInterrupt if interrupt == "backup" else OSError
    with pytest.raises(interruption, match="interrupt-"):
        asyncio.run(
            resume_assemblyline_case(
                polling_settings(max_polls=1),
                credentials(),
                case=case,
                inner=demo_transport(FIXTURE.read_bytes(), []),
            )
        )
    state["capture"] = True
    with pytest.raises(ConnectorError, match="^stop$"):
        asyncio.run(
            resume_assemblyline_case(
                polling_settings(max_polls=1),
                credentials(),
                case=case,
                inner=demo_transport(FIXTURE.read_bytes(), []),
            )
        )
    assert state["seen"] is not None
    seen_json, seen_html = state["seen"]
    reason = json.loads(seen_json)["reputation"]["assemblyline"]["reason"]
    assert reason.encode() in seen_html
    if interrupt == "journal":
        assert seen_json == original_json
        assert seen_html == original_html
    else:
        assert seen_json != original_json
        assert seen_html != original_html


def test_partial_journal_write_is_not_left_as_the_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mail_triage import connections

    case = tmp_path / "case"
    execute(case)
    before = (case / "report.json").read_bytes()
    real_write_all = connections._write_all

    def write_all(descriptor: int, contents: bytes) -> None:
        if contents.startswith(b'{"version":1'):
            os.write(descriptor, contents[:1])
            raise OSError(errno.EIO, "short journal")
        real_write_all(descriptor, contents)

    monkeypatch.setattr(connections, "_write_all", write_all)
    with pytest.raises(OSError, match="short journal"):
        asyncio.run(
            resume_assemblyline_case(
                polling_settings(max_polls=1),
                credentials(),
                case=case,
                inner=demo_transport(FIXTURE.read_bytes(), []),
            )
        )
    monkeypatch.setattr(connections, "_write_all", real_write_all)
    assert not (case / "publish-journal.json").exists()
    assert (case / "report.json").read_bytes() == before
    asyncio.run(
        resume_assemblyline_case(
            polling_settings(max_polls=1),
            credentials(),
            case=case,
            inner=demo_transport(FIXTURE.read_bytes(), []),
        )
    )
    assert (case / "report.json").is_file()


def test_journal_rename_error_removes_unpublished_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = tmp_path / "case"
    execute(case)
    before = (case / "report.json").read_bytes()
    real_rename = os.rename

    def rename(
        src: str | os.PathLike[str],
        dst: str | os.PathLike[str],
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if os.fsdecode(dst) == "publish-journal.json":
            assert os.fsdecode(src).startswith(".journal-")
            raise OSError(errno.EIO, "journal rename failed")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    with monkeypatch.context() as fault:
        fault.setattr(os, "rename", rename)
        with pytest.raises(OSError, match="journal rename failed"):
            asyncio.run(
                resume_assemblyline_case(
                    polling_settings(max_polls=1),
                    credentials(),
                    case=case,
                    inner=demo_transport(FIXTURE.read_bytes(), []),
                )
            )

    assert (case / "report.json").read_bytes() == before
    assert not (case / "publish-journal.json").exists()
    assert not list(case.glob(".journal-*"))
    asyncio.run(
        resume_assemblyline_case(
            polling_settings(max_polls=1),
            credentials(),
            case=case,
            inner=demo_transport(FIXTURE.read_bytes(), []),
        )
    )
    assert (case / "report.json").is_file()


def test_fifo_journal_does_not_block_while_the_case_is_locked(tmp_path: Path) -> None:
    case = tmp_path / "case"
    execute(case)
    os.mkfifo(case / "publish-journal.json")

    async def attempt() -> None:
        await resume_assemblyline_case(
            polling_settings(max_polls=1),
            credentials(),
            case=case,
            inner=demo_transport(FIXTURE.read_bytes(), []),
        )

    with pytest.raises(ConnectorError, match="^case_rejected$"):
        asyncio.run(asyncio.wait_for(attempt(), timeout=2))


def test_ingest_keeps_writes_on_the_created_directory_inode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "case"
    held = tmp_path / "held"

    def swap_after_create(
        path: Path, raw: bytes, report: Report, *, parent_fd: int | None = None
    ) -> int:
        descriptor = write_case(path, raw, report, parent_fd=parent_fd)
        os.rename(path, held)
        path.mkdir()
        return descriptor

    monkeypatch.setattr("mail_triage.connections.write_case", swap_after_create)
    execute(output)
    assert (held / "wrapper.eml").is_file()
    assert (held / "original.eml").is_file()
    assert (held / "connectors.json").is_file()
    assert list(output.iterdir()) == []


def test_publish_leaves_snapshot_unchanged_when_html_is_a_directory(tmp_path: Path) -> None:
    case = tmp_path / "case"
    execute(case)
    before_report = (case / "report.json").read_bytes()
    before_connectors = (case / "connectors.json").read_bytes()
    histories = sorted(case.glob("assemblyline-readback-*.json"))
    (case / "report.html").unlink()
    (case / "report.html").mkdir()
    with pytest.raises(IsADirectoryError):
        asyncio.run(
            resume_assemblyline_case(
                polling_settings(max_polls=1),
                credentials(),
                case=case,
                inner=demo_transport(FIXTURE.read_bytes(), []),
            )
        )
    assert (case / "report.json").read_bytes() == before_report
    assert (case / "connectors.json").read_bytes() == before_connectors
    assert sorted(case.glob("assemblyline-readback-*.json")) == histories
    assert not (case / "assemblyline-analysis.json").exists()
    assert (case / "report.html").is_dir()


def test_sigint_during_model_review_is_not_a_completed_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from mail_triage import assemblyline_results, model_adapter, service_adapters
    from mail_triage.transport import build_client as real_build_client

    config = tmp_path / "config.json"
    config.write_text(polling_settings().model_dump_json())
    output = tmp_path / "case"
    started = threading.Event()
    release = threading.Event()
    demo = demo_transport(FIXTURE.read_bytes(), [])

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/chat/completions":
            started.set()
            while not release.is_set():
                await asyncio.sleep(0.01)
        return await demo.handle_async_request(request)

    def build_client(
        policy: EndpointPolicy,
        routes: set[tuple[str, str]],
        inner: httpx.AsyncBaseTransport | None = None,
    ) -> httpx.AsyncClient:
        return real_build_client(policy, routes, inner or httpx.MockTransport(handler))

    for module in (graph_ingest, assemblyline_results, service_adapters, model_adapter):
        monkeypatch.setattr(module, "build_client", build_client)

    def interrupt() -> None:
        assert started.wait(timeout=5)
        os.kill(os.getpid(), signal.SIGINT)
        release.set()

    threading.Thread(target=interrupt, daemon=True).start()
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(
            json.dumps(
                {
                    "graph_token": DEMO_TOKEN,
                    "assemblyline_key": DEMO_TOKEN,
                    "sublime_key": DEMO_TOKEN,
                    "model_key": DEMO_TOKEN,
                }
            )
        ),
    )
    code = main(
        [
            "graph-ingest",
            "--config",
            str(config),
            "--message-id",
            DEMO_MESSAGE_ID,
            "--attachment-id",
            DEMO_ATTACHMENT_ID,
            "--out",
            str(output),
            "--allow-egress",
            "--secrets-stdin",
        ]
    )
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert code == 130
    assert summary["cancelled"] is True
    assert summary["status"] != "COMPLETED"
    assert summary["pydantic_ai"] == "OBSERVED"
    saved = json.loads((output / "connectors.json").read_text())
    assert saved["cancelled"] is True
    assert saved["model"]["status"] == "OBSERVED"
    assert saved["model"]["reason"] != "Skipped after cancellation."


def test_committed_readback_succeeds_when_backup_cleanup_temporarily_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = tmp_path / "case"
    execute(case)
    before = (case / "report.json").read_bytes()
    original_unlink = os.unlink
    failed: list[str] = []

    def unlink(path: str | os.PathLike[str], *, dir_fd: int | None = None) -> None:
        name = os.fsdecode(path)
        if name.startswith(".backup-") and not failed:
            failed.append(name)
            raise OSError(errno.EIO, "temporary backup cleanup failure")
        original_unlink(path, dir_fd=dir_fd)

    with monkeypatch.context() as temporary:
        temporary.setattr(os, "unlink", unlink)
        asyncio.run(
            resume_assemblyline_case(
                polling_settings(max_polls=1),
                credentials(),
                case=case,
                inner=demo_transport(FIXTURE.read_bytes(), []),
            )
        )

    assert len(failed) == 1
    assert (case / failed[0]).exists()
    assert not (case / "publish-journal.json").exists()
    after = (case / "report.json").read_bytes()
    assert after != before
    reason = Report.model_validate_json(after).reputation.assemblyline.reason
    assert reason in (case / "report.html").read_text()
    asyncio.run(
        resume_assemblyline_case(
            polling_settings(max_polls=1),
            credentials(),
            case=case,
            inner=demo_transport(FIXTURE.read_bytes(), []),
        )
    )
    assert not (case / failed[0]).exists()
