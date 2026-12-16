"""Integration tests for syspulse.cli."""

import json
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
