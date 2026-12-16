"""System health rule engine and anomaly diagnostics."""

from __future__ import annotations

from .models import (
    CpuSnapshot,
    DiskPartition,
    HealthFinding,
    HealthThresholds,
    MemorySnapshot,
    ProcessInfo,
)

_SEVERITY_RANK = {"ok": 0, "warning": 1, "critical": 2}


def _check_threshold(
    value: float,
    warn: float,
    crit: float | None,
    category: str,
    label: str,
    warn_rec: str,
    crit_rec: str = "",
) -> HealthFinding | None:
    if crit is not None and value >= crit:
        return HealthFinding(
            severity="critical",
            category=category,
            message=f"{label} is critically high at {value:.1f}% (threshold {crit:.0f}%).",
            recommendation=crit_rec or warn_rec,
        )
    if value >= warn:
        return HealthFinding(
            severity="warning",
            category=category,
            message=f"{label} is elevated at {value:.1f}% (threshold {warn:.0f}%).",
            recommendation=warn_rec,
        )
    return None


def evaluate_health(
    cpu: CpuSnapshot,
    memory: MemorySnapshot,
    disks: list[DiskPartition],
    processes: list[ProcessInfo],
    thresholds: HealthThresholds | None = None,
) -> tuple[list[HealthFinding], str]:
    """Evaluate collected metrics against thresholds and return findings + overall status."""
    cfg = thresholds or HealthThresholds()
    findings: list[HealthFinding] = []

    cpu_finding = _check_threshold(
        value=cpu.total_percent,
        warn=cfg.cpu_warn,
        crit=cfg.cpu_crit,
        category="cpu",
        label="CPU utilization",
        warn_rec="Inspect top CPU consumers with `syspulse top --sort cpu`.",
        crit_rec="Immediate CPU saturation — terminate or throttle runaway processes.",
    )
    if cpu_finding:
        findings.append(cpu_finding)

    mem_finding = _check_threshold(
        value=memory.percent,
        warn=cfg.mem_warn,
        crit=cfg.mem_crit,
        category="memory",
        label="RAM usage",
        warn_rec="Inspect top memory consumers with `syspulse top --sort memory`.",
        crit_rec="System RAM nearly exhausted; close heavy workloads to prevent paging/OOM.",
    )
    if mem_finding:
        findings.append(mem_finding)

    if memory.swap_total_bytes > 0:
        swap_finding = _check_threshold(
            value=memory.swap_percent,
            warn=cfg.swap_warn,
            crit=None,
            category="swap",
            label="Swap usage",
            warn_rec="High swap pressure may degrade responsiveness; free physical RAM.",
        )
        if swap_finding:
            findings.append(swap_finding)

    for disk in disks:
        disk_finding = _check_threshold(
            value=disk.percent,
            warn=cfg.disk_warn,
            crit=cfg.disk_crit,
            category="disk",
            label=f"Disk '{disk.mountpoint}'",
            warn_rec=f"Run `syspulse hogs {disk.mountpoint}` to locate large files.",
            crit_rec=f"Disk '{disk.mountpoint}' is nearly full; free space immediately.",
        )
        if disk_finding:
            findings.append(disk_finding)

    warn_bytes = int(cfg.proc_mem_warn_mb * 1024 * 1024)
    for proc in processes:
        if proc.memory_rss_bytes >= warn_bytes:
            rss_mb = proc.memory_rss_bytes / (1024 * 1024)
            findings.append(
                HealthFinding(
                    severity="warning",
                    category="process",
                    message=(
                        f"Process '{proc.name}' (PID {proc.pid}) uses "
                        f"{rss_mb:.0f} MB RSS (threshold {cfg.proc_mem_warn_mb:.0f} MB)."
                    ),
                    recommendation="Verify whether this memory footprint is expected.",
                )
            )
        if proc.status == "zombie":
            findings.append(
                HealthFinding(
                    severity="warning",
                    category="process",
                    message=f"Zombie process detected: '{proc.name}' (PID {proc.pid}).",
                    recommendation="Check parent process to reap stale child processes.",
                )
            )

    if not findings:
        findings.append(
            HealthFinding(
                severity="ok",
                category="system",
                message="All CPU, memory, swap, disk, and process checks are within healthy thresholds.",
                recommendation="No action required.",
            )
        )

    overall = max(findings, key=lambda f: _SEVERITY_RANK.get(f.severity, 0)).severity
    return findings, overall
