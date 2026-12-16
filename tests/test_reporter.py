"""Unit tests for syspulse.reporter."""

import json

from rich.console import Console

from syspulse.collectors import collect_system_report
from syspulse.reporter import (
    build_live_dashboard,
    format_bytes,
    format_uptime,
    render_status,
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
