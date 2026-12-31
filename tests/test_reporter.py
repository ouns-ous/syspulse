"""Unit tests for syspulse.reporter."""

import json

from rich.console import Console

from syspulse.analyzer import diff_reports
from syspulse.collectors import (
    collect_env_audit,
    collect_io_rates,
    collect_network_connections,
    collect_process_detail,
    collect_process_tree,
    collect_system_report,
)
from syspulse.models import ProbeResult
from syspulse.reporter import (
    build_live_dashboard,
    diff_to_markdown,
    format_bytes,
    format_rate,
    format_signed_bytes,
    format_uptime,
    render_connections,
    render_diff,
    render_env_audit,
    render_io_rates,
    render_probe_results,
    render_process_detail,
    render_process_tree,
    render_status,
    report_to_html,
    report_to_json,
    report_to_markdown,
)


def test_format_helpers() -> None:
    assert format_bytes(500) == "500 B"
    assert format_bytes(2048) == "2.0 KB"
    assert format_bytes(5 * 1024 * 1024) == "5.0 MB"
    assert format_uptime(90) == "1m"
    assert format_uptime(3 * 3600 + 15 * 60) == "3h 15m"
    assert format_uptime(2 * 86400 + 4 * 3600 + 5 * 60) == "2d 4h 5m"


def test_report_exports_and_rich_rendering() -> None:
    report = collect_system_report(top_n=3, cpu_interval=0.05)

    json_str = report_to_json(report)
    parsed = json.loads(json_str)
    assert parsed["host"]["hostname"] == report.host.hostname
    assert parsed["overall_status"] in {"ok", "warning", "critical"}

    md_str = report_to_markdown(report)
    assert "# SysPulse Diagnostic Report" in md_str
    assert "## Health Findings" in md_str
    assert "## Disk Partitions" in md_str

    console = Console(record=True, width=120)
    render_status(report, console)
    text_out = console.export_text()
    assert "SysPulse Overview" in text_out
    assert "Disk Partitions" in text_out

    dashboard = build_live_dashboard(report)
    assert dashboard is not None

    html_str = report_to_html(report)
    assert "<!DOCTYPE html>" in html_str
    assert "SysPulse Diagnostic Report" in html_str
    assert report.host.hostname in html_str


def test_io_process_and_diff_rendering(capsys) -> None:
    import os

    assert format_signed_bytes(0) == "0 B"
    assert format_signed_bytes(2048) == "+2.0 KB"
    assert format_signed_bytes(-2048) == "-2.0 KB"
    assert format_rate(1024) == "1.0 KB/s"

    console = Console(record=True, width=120)
    io_snap = collect_io_rates(interval=0.1)
    render_io_rates(io_snap, console)
    detail = collect_process_detail(os.getpid(), sample_interval=0.02)
    render_process_detail(detail, console)

    r1 = collect_system_report(top_n=2, cpu_interval=0.05)
    r2 = collect_system_report(top_n=2, cpu_interval=0.05)
    diff = diff_reports(r1, r2)
    render_diff(diff, console)
    out_txt = console.export_text()
    assert "Network Throughput" in out_txt
    assert "Process Inspector" in out_txt
    assert "SysPulse Baseline Diff" in out_txt

    md_diff = diff_to_markdown(diff)
    assert "# SysPulse Baseline Diff" in md_diff


def test_v12_renderers(monkeypatch) -> None:
    import os

    monkeypatch.setenv("SYSPULSE_SAMPLE_SECRET", "hidden")
    console = Console(record=True, width=120)

    tree_nodes = collect_process_tree(root=os.getpid(), max_depth=1)
    render_process_tree(tree_nodes, console)

    conn_report = collect_network_connections(limit=5)
    render_connections(conn_report, console)

    probes = [
        ProbeResult(
            target="127.0.0.1:8000",
            kind="tcp",
            host="127.0.0.1",
            port=8000,
            ok=True,
            latency_ms=1.25,
            resolved_ips=["127.0.0.1"],
        ),
        ProbeResult(
            target="down.invalid:9000",
            kind="tcp",
            host="down.invalid",
            port=9000,
            ok=False,
            latency_ms=12.5,
            error="Connection refused",
        ),
    ]
    render_probe_results(probes, console)

    audit = collect_env_audit(name_filter="SYSPULSE_SAMPLE")
    render_env_audit(audit, console, show_vars=True)

    rendered = console.export_text()
    assert "Process Hierarchy" in rendered
    assert "Active Network Connections" in rendered
    assert "Connectivity & Latency Probes" in rendered
    assert "Environment & PATH Audit" in rendered
    assert "***REDACTED***" in rendered
