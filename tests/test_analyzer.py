"""Unit tests for syspulse.analyzer."""

from syspulse.analyzer import evaluate_health
from syspulse.models import (
    CpuSnapshot,
    DiskPartition,
    HealthThresholds,
    MemorySnapshot,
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
