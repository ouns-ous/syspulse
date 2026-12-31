"""Integration tests for syspulse.cli."""

import json
import os
from pathlib import Path

from rich.console import Console

from syspulse.cli import main


def test_cli_status_json(capsys) -> None:
    rc = main(["status", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert "host" in data
    assert "cpu" in data
    assert "memory" in data


def test_cli_top_and_disk_and_net_json(capsys) -> None:
    assert main(["top", "--limit", "3", "--sort", "cpu", "--json"]) == 0
    procs = json.loads(capsys.readouterr().out)
    assert len(procs) <= 3

    assert main(["disk", "--json"]) == 0
    disks = json.loads(capsys.readouterr().out)
    assert len(disks) >= 1

    assert main(["net", "--json"]) == 0
    ifaces = json.loads(capsys.readouterr().out)
    assert len(ifaces) >= 1


def test_cli_hogs_and_missing_dir(tmp_path: Path, capsys) -> None:
    (tmp_path / "big.dat").write_bytes(b"a" * 2048)
    assert main(["hogs", str(tmp_path), "--min-mb", "0.001", "--json"]) == 0
    items = json.loads(capsys.readouterr().out)
    assert len(items) == 1
    assert items[0]["size_bytes"] == 2048

    console = Console(record=True)
    assert main(["hogs", str(tmp_path / "missing")], console=console) == 2


def test_cli_doctor_and_report_file(tmp_path: Path, capsys) -> None:
    rc = main(
        [
            "doctor",
            "--cpu-warn",
            "101",
            "--mem-warn",
            "101",
            "--disk-warn",
            "101",
            "--proc-mem-mb",
            "999999",
            "--json",
        ]
    )
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["overall_status"] == "ok"

    rc_crit = main(["doctor", "--cpu-warn", "0", "--cpu-crit", "0", "--json"])
    assert rc_crit == 2
    doc_crit = json.loads(capsys.readouterr().out)
    assert doc_crit["overall_status"] == "critical"

    out_md = tmp_path / "diag.md"
    assert main(["report", "--format", "md", "--output", str(out_md)]) == 0
    assert out_md.exists()
    assert "# SysPulse Diagnostic Report" in out_md.read_text(encoding="utf-8")


def test_cli_watch_bounded_iterations() -> None:
    console = Console(record=True, width=120)
    rc = main(["watch", "--interval", "0.3", "--iterations", "1"], console=console)
    assert rc == 0


def test_cli_io_inspect_diff_and_html_report(tmp_path: Path, capsys) -> None:
    assert main(["io", "--interval", "0.1", "--json"]) == 0
    io_payload = json.loads(capsys.readouterr().out)
    assert "interval_seconds" in io_payload
    assert "network" in io_payload

    assert main(["inspect", str(os.getpid()), "--json"]) == 0
    proc_payload = json.loads(capsys.readouterr().out)
    assert proc_payload["pid"] == os.getpid()

    console = Console(record=True, width=120)
    assert main(["inspect", "99999999"], console=console) == 2

    baseline = tmp_path / "baseline.json"
    later = tmp_path / "later.json"
    assert main(["report", "--format", "json", "--top", "3", "-o", str(baseline)], console=console) == 0
    assert main(["report", "--format", "json", "--top", "3", "-o", str(later)], console=console) == 0
    capsys.readouterr()

    assert main(["diff", str(baseline), str(later), "--json"]) == 0
    diff_payload = json.loads(capsys.readouterr().out)
    assert "cpu_delta_percent" in diff_payload
    assert "disk_deltas" in diff_payload

    assert main(["diff", str(baseline), "--live", "--format", "markdown"]) == 0
    diff_md = capsys.readouterr().out
    assert "# SysPulse Baseline Diff" in diff_md

    out_html = tmp_path / "diag.html"
    assert main(["report", "--format", "html", "--top", "3", "--output", str(out_html)], console=console) == 0
    assert out_html.exists()
    assert "<!DOCTYPE html>" in out_html.read_text(encoding="utf-8")


def test_cli_tree_connections_probe_and_env(monkeypatch, capsys) -> None:
    import socket

    assert main(["tree", "--root", str(os.getpid()), "--depth", "1", "--json"]) == 0
    tree_payload = json.loads(capsys.readouterr().out)
    assert len(tree_payload) == 1
    assert tree_payload[0]["pid"] == os.getpid()

    console = Console(record=True, width=120)
    assert main(["tree", "--root", "99999999"], console=console) == 2
    capsys.readouterr()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    tmp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp_sock.bind(("127.0.0.1", 0))
    closed_port = tmp_sock.getsockname()[1]
    tmp_sock.close()

    try:
        assert main(["connections", "--port", str(port), "--json"]) == 0
        conn_payload = json.loads(capsys.readouterr().out)
        assert conn_payload["total_count"] >= 1

        assert main(["probe", f"127.0.0.1:{port}", "--timeout", "1.0", "--json"]) == 0
        probe_ok = json.loads(capsys.readouterr().out)
        assert probe_ok[0]["ok"] is True

        assert main(["probe", f"127.0.0.1:{closed_port}", "--timeout", "0.5", "--json"]) == 1
        probe_fail = json.loads(capsys.readouterr().out)
        assert probe_fail[0]["ok"] is False
    finally:
        srv.close()

    monkeypatch.setenv("SYSPULSE_CLI_API_KEY", "secret-val")
    assert main(["env", "--filter", "SYSPULSE_CLI", "--json"]) == 0
    env_payload = json.loads(capsys.readouterr().out)
    assert env_payload["variables"]["SYSPULSE_CLI_API_KEY"] == "***REDACTED***"
