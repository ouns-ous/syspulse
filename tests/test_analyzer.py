"""Unit tests for syspulse.analyzer."""

from syspulse.analyzer import diff_reports, evaluate_health
from syspulse.models import (
    CpuSnapshot,
    DiskPartition,
    HealthThresholds,
    MemorySnapshot,
    NetworkInterfaceStats,
    ProcessInfo,
)


def _sample_cpu(total: float = 25.0) -> CpuSnapshot:
    return CpuSnapshot(
        physical_cores=4,
        logical_cores=8,
        total_percent=total,
        per_core_percent=[total] * 8,
        freq_mhz=3200.0,
        load_avg=None,
    )


def _sample_mem(percent: float = 40.0, swap_percent: float = 10.0, swap_total: int = 1024**3) -> MemorySnapshot:
    total = 16 * (1024**3)
    used = int(total * (percent / 100.0))
    return MemorySnapshot(
        total_bytes=total,
        available_bytes=total - used,
        used_bytes=used,
        percent=percent,
        swap_total_bytes=swap_total,
        swap_used_bytes=int(swap_total * (swap_percent / 100.0)),
        swap_percent=swap_percent,
    )


def _sample_disk(percent: float = 50.0) -> DiskPartition:
    total = 500 * (1024**3)
    used = int(total * (percent / 100.0))
    return DiskPartition(
        device="C:\\",
        mountpoint="C:\\",
        fstype="NTFS",
        total_bytes=total,
        used_bytes=used,
        free_bytes=total - used,
        percent=percent,
    )


def _sample_proc(rss_mb: int = 120, status: str = "running") -> ProcessInfo:
    return ProcessInfo(
        pid=1234,
        name="python.exe",
        status=status,
        username="user",
        cpu_percent=4.5,
        memory_percent=1.2,
        memory_rss_bytes=rss_mb * 1024 * 1024,
        num_threads=4,
    )


def test_evaluate_health_ok() -> None:
    findings, overall = evaluate_health(
        cpu=_sample_cpu(20.0),
        memory=_sample_mem(35.0, swap_percent=5.0),
        disks=[_sample_disk(45.0)],
        processes=[_sample_proc(150)],
    )
    assert overall == "ok"
    assert len(findings) == 1
    assert findings[0].severity == "ok"


def test_evaluate_health_warnings_and_criticals() -> None:
    thresholds = HealthThresholds(cpu_warn=70.0, cpu_crit=90.0, mem_warn=75.0, disk_warn=80.0, proc_mem_warn_mb=500.0)
    findings, overall = evaluate_health(
        cpu=_sample_cpu(92.0),
        memory=_sample_mem(82.0, swap_percent=75.0),
        disks=[_sample_disk(88.0)],
        processes=[_sample_proc(700), _sample_proc(50, status="zombie")],
        thresholds=thresholds,
    )
    assert overall == "critical"
    categories = {f.category for f in findings}
    assert {"cpu", "memory", "swap", "disk", "process"}.issubset(categories)
    assert any(f.severity == "critical" and f.category == "cpu" for f in findings)
    assert any("Zombie process" in f.message for f in findings)


def test_evaluate_health_network_errors() -> None:
    iface = NetworkInterfaceStats(
        name="eth0",
        is_up=True,
        speed_mbps=1000,
        bytes_sent=1000,
        bytes_recv=2000,
        packets_sent=10,
        packets_recv=20,
        errin=40,
        errout=25,
        ipv4_addresses=["192.168.1.10"],
    )
    findings, overall = evaluate_health(
        cpu=_sample_cpu(15.0),
        memory=_sample_mem(30.0, swap_percent=5.0),
        disks=[_sample_disk(40.0)],
        processes=[_sample_proc(100)],
        thresholds=HealthThresholds(net_err_warn=50),
        network_interfaces=[iface],
    )
    assert overall == "warning"
    assert any(f.category == "network" and "65 packet errors" in f.message for f in findings)


def test_diff_reports_computes_deltas() -> None:
    before = {
        "generated_at_iso": "2026-12-26T10:00:00+00:00",
        "host": {"hostname": "workstation"},
        "cpu": {"total_percent": 20.0},
        "memory": {"percent": 40.0, "used_bytes": 4_000_000, "swap_percent": 5.0},
        "disks": [{"mountpoint": "C:\\", "used_bytes": 100_000, "free_bytes": 900_000, "percent": 10.0}],
        "listening_ports": [
            {"protocol": "TCP", "local_addr": "127.0.0.1", "port": 8000, "process_name": "python.exe"}
        ],
        "top_processes": [
            {"pid": 101, "name": "python.exe", "memory_rss_bytes": 50_000, "cpu_percent": 2.0},
            {"pid": 102, "name": "old.exe", "memory_rss_bytes": 20_000, "cpu_percent": 1.0},
        ],
        "network_interfaces": [
            {"name": "Wi-Fi", "bytes_recv": 1000, "bytes_sent": 500, "errin": 0, "errout": 0}
        ],
    }
    after = {
        "generated_at_iso": "2026-12-26T10:05:00+00:00",
        "host": {"hostname": "workstation"},
        "cpu": {"total_percent": 35.5},
        "memory": {"percent": 48.0, "used_bytes": 4_800_000, "swap_percent": 7.5},
        "disks": [{"mountpoint": "C:\\", "used_bytes": 150_000, "free_bytes": 850_000, "percent": 15.0}],
        "listening_ports": [
            {"protocol": "TCP", "local_addr": "127.0.0.1", "port": 9000, "process_name": "node.exe"}
        ],
        "top_processes": [
            {"pid": 101, "name": "python.exe", "memory_rss_bytes": 80_000, "cpu_percent": 6.5},
            {"pid": 205, "name": "new.exe", "memory_rss_bytes": 30_000, "cpu_percent": 3.0},
        ],
        "network_interfaces": [
            {"name": "Wi-Fi", "bytes_recv": 3500, "bytes_sent": 1500, "errin": 1, "errout": 0}
        ],
    }

    diff = diff_reports(before, after)
    assert diff.hostname == "workstation"
    assert diff.cpu_delta_percent == 15.5
    assert diff.mem_delta_percent == 8.0
    assert diff.mem_used_delta_bytes == 800_000
    assert diff.swap_delta_percent == 2.5
    assert len(diff.disk_deltas) == 1
    assert diff.disk_deltas[0].used_delta_bytes == 50_000
    assert [p["port"] for p in diff.opened_ports] == [9000]
    assert [p["port"] for p in diff.closed_ports] == [8000]
    assert len(diff.process_deltas) == 1
    assert diff.process_deltas[0].rss_delta_bytes == 30_000
    assert [p["pid"] for p in diff.new_processes] == [205]
    assert [p["pid"] for p in diff.exited_processes] == [102]
    assert diff.network_deltas[0].rx_delta_bytes == 2500
    assert diff.network_deltas[0].err_delta == 1
