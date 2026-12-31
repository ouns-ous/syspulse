"""Unit tests for syspulse.collectors."""

import os
from pathlib import Path

import pytest

from syspulse.collectors import (
    collect_cpu_snapshot,
    collect_disks,
    collect_env_audit,
    collect_host_info,
    collect_io_rates,
    collect_memory_snapshot,
    collect_network_connections,
    collect_network_interfaces,
    collect_process_detail,
    collect_process_tree,
    collect_system_report,
    collect_top_processes,
    probe_targets,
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


def test_collect_process_tree_and_connections() -> None:
    import socket

    roots = collect_process_tree(root=os.getpid(), max_depth=1)
    assert len(roots) == 1
    assert roots[0].pid == os.getpid()
    assert roots[0].children == []

    filtered = collect_process_tree(name_filter=str(os.getpid()))
    assert len(filtered) >= 1

    with pytest.raises(LookupError):
        collect_process_tree(root=99999999)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    cli = socket.create_connection(("127.0.0.1", port), timeout=2.0)
    try:
        conn_report = collect_network_connections(port_filter=port)
        assert conn_report.total_count >= 1
        assert any(c.local_port == port or c.remote_port == port for c in conn_report.connections)
        assert sum(conn_report.state_counts.values()) == conn_report.total_count
    finally:
        cli.close()
        srv.close()


def test_probe_targets_and_env_audit(tmp_path: Path, monkeypatch) -> None:
    import http.server
    import socket
    import threading

    class _OkHandler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            self.send_response(200)
            self.end_headers()

        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    # Reserve and immediately close an unused port to guarantee connection failure
    tmp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp_sock.bind(("127.0.0.1", 0))
    closed_port = tmp_sock.getsockname()[1]
    tmp_sock.close()

    try:
        results = probe_targets(
            [
                f"http://127.0.0.1:{port}/health",
                f"127.0.0.1:{port}",
                "localhost",
                f"127.0.0.1:{closed_port}",
            ],
            timeout=1.5,
        )
        assert len(results) == 4
        assert results[0].kind == "http" and results[0].ok is True and results[0].status_code == 200
        assert results[1].kind == "tcp" and results[1].ok is True
        assert results[2].kind == "dns" and results[2].ok is True and len(results[2].resolved_ips) >= 1
        assert results[3].kind == "tcp" and results[3].ok is False and results[3].error
    finally:
        server.shutdown()
        server.server_close()

    existing_dir = tmp_path / "bin"
    existing_dir.mkdir()
    missing_dir = tmp_path / "missing_bin"
    monkeypatch.setenv("PATH", os.pathsep.join([str(existing_dir), str(existing_dir), str(missing_dir)]))
    monkeypatch.setenv("SYSPULSE_TEST_TOKEN", "super-secret-value")
    monkeypatch.setenv("SYSPULSE_TEST_PUBLIC", "visible-value")

    audit = collect_env_audit(name_filter="SYSPULSE_TEST")
    assert len(audit.path_entries) == 3
    assert audit.missing_path_count == 1
    assert audit.duplicate_path_count == 1
    assert audit.path_entries[1].duplicate_of == 1
    assert audit.path_entries[2].exists is False
    assert audit.variables["SYSPULSE_TEST_TOKEN"] == "***REDACTED***"
    assert audit.variables["SYSPULSE_TEST_PUBLIC"] == "visible-value"
    assert audit.redacted_count == 1
