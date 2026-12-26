"""Unit tests for syspulse.collectors."""

import os
from pathlib import Path

import pytest

from syspulse.collectors import (
    collect_cpu_snapshot,
    collect_disks,
    collect_host_info,
    collect_io_rates,
    collect_memory_snapshot,
    collect_network_interfaces,
    collect_process_detail,
    collect_system_report,
    collect_top_processes,
    scan_disk_hogs,
)


def test_core_collectors_return_valid_snapshots() -> None:
    host = collect_host_info()
    assert host.hostname
    assert host.uptime_seconds >= 0.0

    cpu = collect_cpu_snapshot(interval=0.05)
    assert cpu.logical_cores >= 1
    assert 0.0 <= cpu.total_percent <= 100.0

    mem = collect_memory_snapshot()
    assert mem.total_bytes > 0
    assert 0.0 <= mem.percent <= 100.0

    disks = collect_disks()
    assert len(disks) >= 1

    procs = collect_top_processes(limit=5, sort_by="memory", sample_interval=0.02)
    assert 1 <= len(procs) <= 5

    ifaces = collect_network_interfaces()
    assert len(ifaces) >= 1


def test_scan_disk_hogs_files_and_dirs(tmp_path: Path) -> None:
    sub_a = tmp_path / "alpha"
    sub_b = tmp_path / "beta"
    sub_a.mkdir()
    sub_b.mkdir()

    (sub_a / "small.bin").write_bytes(b"x" * 512)
    (sub_a / "large.bin").write_bytes(b"y" * 4096)
    (sub_b / "huge.bin").write_bytes(b"z" * 8192)

    files = scan_disk_hogs(tmp_path, top_n=5, min_size_bytes=1024, mode="files")
    assert len(files) == 2
    assert files[0].path.endswith("huge.bin")
    assert files[0].size_bytes == 8192
    assert files[1].size_bytes == 4096

    dirs = scan_disk_hogs(tmp_path, top_n=5, min_size_bytes=1024, mode="dirs")
    assert len(dirs) == 2
    assert dirs[0].is_dir is True
    assert dirs[0].path.endswith("beta")
    assert dirs[0].size_bytes == 8192
    assert dirs[1].size_bytes == 4608


def test_scan_disk_hogs_missing_path(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        scan_disk_hogs(tmp_path / "does-not-exist")


def test_collect_system_report_structure() -> None:
    report = collect_system_report(top_n=3, cpu_interval=0.05)
    assert report.overall_status in {"ok", "warning", "critical"}
    assert len(report.findings) >= 1
    assert len(report.top_processes) <= 3


def test_collect_memory_snapshot_handles_swap_runtime_error(monkeypatch) -> None:
    def _boom():
        raise RuntimeError("PdhAddEnglishCounterW failed")

    monkeypatch.setattr("syspulse.collectors.psutil.swap_memory", _boom)
    mem = collect_memory_snapshot()
    assert mem.total_bytes > 0
    assert mem.swap_total_bytes == 0
    assert mem.swap_used_bytes == 0
    assert mem.swap_percent == 0.0


def test_collect_io_rates_and_process_detail() -> None:
    io_snap = collect_io_rates(interval=0.1)
    assert io_snap.interval_seconds >= 0.05
    assert isinstance(io_snap.network, list)
    if io_snap.disk is not None:
        assert io_snap.disk.read_bytes_per_sec >= 0.0
        assert io_snap.disk.write_bytes_per_sec >= 0.0

    detail = collect_process_detail(os.getpid(), sample_interval=0.02)
    assert detail.pid == os.getpid()
    assert detail.name
    assert detail.memory_rss_bytes > 0
    assert detail.num_threads >= 1

    with pytest.raises(LookupError):
        collect_process_detail(99999999)
