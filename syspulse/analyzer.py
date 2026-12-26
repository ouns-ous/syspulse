"""System health rule engine and anomaly diagnostics."""

from __future__ import annotations

from typing import Any

from .models import (
    CpuSnapshot,
    DiskDelta,
    DiskPartition,
    HealthFinding,
    HealthThresholds,
    MemorySnapshot,
    NetDelta,
    NetworkInterfaceStats,
    ProcessDelta,
    ProcessInfo,
    ReportDiff,
    SystemReport,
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
    network_interfaces: list[NetworkInterfaceStats] | None = None,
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

    if network_interfaces:
        for iface in network_interfaces:
            total_errs = iface.errin + iface.errout
            if total_errs >= cfg.net_err_warn:
                findings.append(
                    HealthFinding(
                        severity="warning",
                        category="network",
                        message=(
                            f"Interface '{iface.name}' recorded {total_errs} packet errors "
                            f"(threshold {cfg.net_err_warn})."
                        ),
                        recommendation="Inspect cable/link quality or run `syspulse net` for counters.",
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


def _as_report_dict(report: SystemReport | dict[str, Any]) -> dict[str, Any]:
    return report.to_dict() if isinstance(report, SystemReport) else report


def diff_reports(
    before: SystemReport | dict[str, Any],
    after: SystemReport | dict[str, Any],
) -> ReportDiff:
    """Compute metric, disk, port, process, and network deltas between two SysPulse reports."""
    b = _as_report_dict(before)
    a = _as_report_dict(after)

    b_cpu = b.get("cpu", {})
    a_cpu = a.get("cpu", {})
    b_mem = b.get("memory", {})
    a_mem = a.get("memory", {})

    b_disks = {d["mountpoint"]: d for d in b.get("disks", []) if "mountpoint" in d}
    a_disks = {d["mountpoint"]: d for d in a.get("disks", []) if "mountpoint" in d}
    disk_deltas: list[DiskDelta] = []
    for mount in sorted(set(b_disks) & set(a_disks)):
        bd, ad = b_disks[mount], a_disks[mount]
        disk_deltas.append(
            DiskDelta(
                mountpoint=mount,
                used_delta_bytes=int(ad["used_bytes"]) - int(bd["used_bytes"]),
                free_delta_bytes=int(ad["free_bytes"]) - int(bd["free_bytes"]),
                percent_delta=round(float(ad["percent"]) - float(bd["percent"]), 1),
            )
        )

    def _port_key(item: dict[str, Any]) -> tuple[str, str, int]:
        return (str(item.get("protocol", "")), str(item.get("local_addr", "")), int(item.get("port", 0)))

    b_ports = {_port_key(p): p for p in b.get("listening_ports", [])}
    a_ports = {_port_key(p): p for p in a.get("listening_ports", [])}
    opened_ports = [a_ports[k] for k in sorted(set(a_ports) - set(b_ports))]
    closed_ports = [b_ports[k] for k in sorted(set(b_ports) - set(a_ports))]

    b_procs = {int(p["pid"]): p for p in b.get("top_processes", []) if "pid" in p}
    a_procs = {int(p["pid"]): p for p in a.get("top_processes", []) if "pid" in p}
    process_deltas: list[ProcessDelta] = []
    for pid in set(b_procs) & set(a_procs):
        bp, ap = b_procs[pid], a_procs[pid]
        process_deltas.append(
            ProcessDelta(
                pid=pid,
                name=str(ap.get("name", bp.get("name", "-"))),
                rss_delta_bytes=int(ap.get("memory_rss_bytes", 0)) - int(bp.get("memory_rss_bytes", 0)),
                cpu_delta=round(float(ap.get("cpu_percent", 0.0)) - float(bp.get("cpu_percent", 0.0)), 1),
            )
        )
    process_deltas.sort(key=lambda d: abs(d.rss_delta_bytes), reverse=True)
    new_processes = [a_procs[pid] for pid in sorted(set(a_procs) - set(b_procs))]
    exited_processes = [b_procs[pid] for pid in sorted(set(b_procs) - set(a_procs))]

    b_net = {n["name"]: n for n in b.get("network_interfaces", []) if "name" in n}
    a_net = {n["name"]: n for n in a.get("network_interfaces", []) if "name" in n}
    network_deltas: list[NetDelta] = []
    for name in sorted(set(b_net) & set(a_net)):
        bn, an = b_net[name], a_net[name]
        b_err = int(bn.get("errin", 0)) + int(bn.get("errout", 0))
        a_err = int(an.get("errin", 0)) + int(an.get("errout", 0))
        network_deltas.append(
            NetDelta(
                name=name,
                rx_delta_bytes=int(an.get("bytes_recv", 0)) - int(bn.get("bytes_recv", 0)),
                tx_delta_bytes=int(an.get("bytes_sent", 0)) - int(bn.get("bytes_sent", 0)),
                err_delta=a_err - b_err,
            )
        )
    network_deltas.sort(key=lambda d: -(abs(d.rx_delta_bytes) + abs(d.tx_delta_bytes)))

    return ReportDiff(
        before_iso=str(b.get("generated_at_iso", "-")),
        after_iso=str(a.get("generated_at_iso", "-")),
        hostname=str(a.get("host", {}).get("hostname", b.get("host", {}).get("hostname", "-"))),
        cpu_delta_percent=round(float(a_cpu.get("total_percent", 0.0)) - float(b_cpu.get("total_percent", 0.0)), 1),
        mem_delta_percent=round(float(a_mem.get("percent", 0.0)) - float(b_mem.get("percent", 0.0)), 1),
        mem_used_delta_bytes=int(a_mem.get("used_bytes", 0)) - int(b_mem.get("used_bytes", 0)),
        swap_delta_percent=round(
            float(a_mem.get("swap_percent", 0.0)) - float(b_mem.get("swap_percent", 0.0)), 1
        ),
        disk_deltas=disk_deltas,
        opened_ports=opened_ports,
        closed_ports=closed_ports,
        process_deltas=process_deltas,
        new_processes=new_processes,
        exited_processes=exited_processes,
        network_deltas=network_deltas,
    )
