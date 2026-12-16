"""Rich terminal renderers and JSON/Markdown diagnostic exporters."""

from __future__ import annotations

import json
from typing import Iterable

from rich import box
from rich.console import Console, Group
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .models import (
    DiskPartition,
    HealthFinding,
    LargeItem,
    ListeningPort,
    NetworkInterfaceStats,
    ProcessInfo,
    SystemReport,
)

_SEVERITY_STYLES = {
    "ok": "bold green",
    "warning": "bold yellow",
    "critical": "bold red",
}


def format_bytes(num_bytes: int) -> str:
    """Format byte counts into human-readable IEC units."""
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if value < 1024.0 or unit == "PB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} PB"


def format_uptime(seconds: float) -> str:
    """Format uptime seconds into 'Xd Xh Xm' string."""
    total_mins = int(max(0.0, seconds) // 60)
    days, rem_mins = divmod(total_mins, 24 * 60)
    hours, mins = divmod(rem_mins, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{mins}m")
    return " ".join(parts)


def _usage_bar(percent: float, width: int = 18) -> str:
    clamped = max(0.0, min(100.0, percent))
    filled = round((clamped / 100.0) * width)
    return "[" + ("#" * filled) + ("-" * (width - filled)) + f"] {clamped:5.1f}%"


def _pct_style(percent: float, warn: float = 80.0, crit: float = 95.0) -> str:
    if percent >= crit:
        return "bold red"
    if percent >= warn:
        return "bold yellow"
    return "green"


def build_overview_panel(report: SystemReport) -> Panel:
    """Build a compact host, CPU, memory, and battery summary panel."""
    host = report.host
    cpu = report.cpu
    mem = report.memory

    grid = Table.grid(expand=True, padding=(0, 2))
    grid.add_column(style="bold cyan", width=16)
    grid.add_column()

    grid.add_row("Host", f"{host.hostname} ({host.os_name} {host.os_release}, {host.machine})")
    grid.add_row("Python / Up", f"Python {host.python_version} | Uptime {format_uptime(host.uptime_seconds)}")

    freq_str = f" @ {cpu.freq_mhz:.0f} MHz" if cpu.freq_mhz else ""
    load_str = f" | Load {cpu.load_avg}" if cpu.load_avg else ""
    cpu_text = Text(_usage_bar(cpu.total_percent), style=_pct_style(cpu.total_percent))
    cpu_text.append(f"  ({cpu.physical_cores}P/{cpu.logical_cores}L{freq_str}{load_str})", style="dim")
    grid.add_row("CPU", cpu_text)

    mem_text = Text(_usage_bar(mem.percent), style=_pct_style(mem.percent))
    mem_text.append(
        f"  ({format_bytes(mem.used_bytes)} / {format_bytes(mem.total_bytes)}, "
        f"{format_bytes(mem.available_bytes)} free)",
        style="dim",
    )
    grid.add_row("Memory", mem_text)

    if mem.swap_total_bytes > 0:
        swap_text = Text(_usage_bar(mem.swap_percent), style=_pct_style(mem.swap_percent, warn=70.0, crit=90.0))
        swap_text.append(f"  ({format_bytes(mem.swap_used_bytes)} / {format_bytes(mem.swap_total_bytes)})", style="dim")
        grid.add_row("Swap", swap_text)

    if report.battery is not None:
        state = "Plugged in" if report.battery.power_plugged else "Discharging"
        eta = f", {format_uptime(report.battery.secs_left)} left" if report.battery.secs_left else ""
        grid.add_row("Battery", f"{report.battery.percent:.0f}% ({state}{eta})")

    status_style = _SEVERITY_STYLES.get(report.overall_status, "white")
    grid.add_row("Health", Text(report.overall_status.upper(), style=status_style))

    return Panel(grid, title="SysPulse Overview", border_style="cyan", box=box.ROUNDED)


def build_disks_table(disks: Iterable[DiskPartition]) -> Table:
    """Build a Rich table of mounted disk partitions."""
    table = Table(title="Disk Partitions", box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("Mount", style="bold")
    table.add_column("Device", style="dim")
    table.add_column("FS", style="cyan")
    table.add_column("Used", justify="right")
    table.add_column("Free", justify="right")
    table.add_column("Total", justify="right")
    table.add_column("Usage", justify="right")

    for d in disks:
        pct = Text(f"{d.percent:.1f}%", style=_pct_style(d.percent, warn=85.0, crit=95.0))
        table.add_row(
            d.mountpoint,
            d.device,
            d.fstype,
            format_bytes(d.used_bytes),
            format_bytes(d.free_bytes),
            format_bytes(d.total_bytes),
            pct,
        )
    return table


def build_processes_table(processes: Iterable[ProcessInfo], sort_by: str = "memory") -> Table:
    """Build a Rich table of top processes."""
    table = Table(title=f"Top Processes (sorted by {sort_by})", box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("PID", justify="right", style="cyan")
    table.add_column("Name", style="bold")
    table.add_column("Status", style="dim")
    table.add_column("CPU %", justify="right")
    table.add_column("MEM %", justify="right")
    table.add_column("RSS", justify="right")
    table.add_column("Threads", justify="right", style="dim")

    for p in processes:
        table.add_row(
            str(p.pid),
            p.name,
            p.status,
            f"{p.cpu_percent:.1f}",
            f"{p.memory_percent:.2f}",
            format_bytes(p.memory_rss_bytes),
            str(p.num_threads),
        )
    return table


def build_ports_table(ports: Iterable[ListeningPort]) -> Table:
    """Build a Rich table of listening TCP/UDP sockets."""
    table = Table(title="Listening Ports", box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("Proto", style="cyan")
    table.add_column("Local Address")
    table.add_column("Port", justify="right", style="bold")
    table.add_column("PID", justify="right", style="dim")
    table.add_column("Process", style="bold green")
    table.add_column("State", style="dim")

    for item in ports:
        table.add_row(
            item.protocol,
            item.local_addr,
            str(item.port),
            str(item.pid) if item.pid is not None else "-",
            item.process_name,
            item.status,
        )
    return table


def build_network_table(interfaces: Iterable[NetworkInterfaceStats]) -> Table:
    """Build a Rich table of network interfaces and traffic stats."""
    table = Table(title="Network Interfaces", box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("Interface", style="bold")
    table.add_column("State")
    table.add_column("IPv4")
    table.add_column("Speed", justify="right", style="dim")
    table.add_column("RX", justify="right")
    table.add_column("TX", justify="right")
    table.add_column("Errors", justify="right")

    for iface in interfaces:
        state = Text("UP", style="green") if iface.is_up else Text("DOWN", style="red")
        ips = ", ".join(iface.ipv4_addresses) if iface.ipv4_addresses else "-"
        speed = f"{iface.speed_mbps} Mbps" if iface.speed_mbps else "-"
        errs = iface.errin + iface.errout
        table.add_row(
            iface.name,
            state,
            ips,
            speed,
            format_bytes(iface.bytes_recv),
            format_bytes(iface.bytes_sent),
            str(errs),
        )
    return table


def build_findings_panel(findings: Iterable[HealthFinding], overall_status: str) -> Panel:
    """Build a Rich panel summarizing health diagnostics."""
    table = Table(box=box.SIMPLE, expand=True, show_header=True)
    table.add_column("Severity", width=10)
    table.add_column("Category", width=10, style="cyan")
    table.add_column("Finding")
    table.add_column("Recommendation", style="dim")

    for f in findings:
        sev_text = Text(f.severity.upper(), style=_SEVERITY_STYLES.get(f.severity, "white"))
        table.add_row(sev_text, f.category, f.message, f.recommendation)

    border = "green" if overall_status == "ok" else ("yellow" if overall_status == "warning" else "red")
    return Panel(table, title=f"System Health Doctor [{overall_status.upper()}]", border_style=border)


def render_status(report: SystemReport, console: Console) -> None:
    """Print full status overview, disks, and health summary."""
    console.print(build_overview_panel(report))
    console.print(build_disks_table(report.disks))
    console.print(build_findings_panel(report.findings, report.overall_status))


def render_processes(processes: list[ProcessInfo], console: Console, sort_by: str = "memory") -> None:
    """Print process table."""
    console.print(build_processes_table(processes, sort_by=sort_by))


def render_ports(ports: list[ListeningPort], console: Console) -> None:
    """Print listening ports table."""
    if not ports:
        console.print("[yellow]No accessible listening ports found.[/yellow]")
        return
    console.print(build_ports_table(ports))


def render_disks(disks: list[DiskPartition], console: Console) -> None:
    """Print disk partition usage table."""
    console.print(build_disks_table(disks))


def render_hogs(items: list[LargeItem], root: str, console: Console) -> None:
    """Print largest files or subdirectories."""
    table = Table(title=f"Largest Entries under {root}", box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("#", justify="right", style="dim", width=4)
    table.add_column("Type", width=5, style="cyan")
    table.add_column("Size", justify="right", style="bold yellow", width=12)
    table.add_column("Path")

    for idx, item in enumerate(items, start=1):
        kind = "DIR" if item.is_dir else "FILE"
        table.add_row(str(idx), kind, format_bytes(item.size_bytes), item.path)
    console.print(table)


def render_network(interfaces: list[NetworkInterfaceStats], console: Console) -> None:
    """Print network interfaces table."""
    console.print(build_network_table(interfaces))


def render_doctor(findings: list[HealthFinding], overall_status: str, console: Console) -> None:
    """Print diagnostic findings panel."""
    console.print(build_findings_panel(findings, overall_status))


def build_live_dashboard(report: SystemReport) -> Layout:
    """Compose a multi-pane Rich Layout for live `syspulse watch` mode."""
    layout = Layout()
    layout.split_column(
        Layout(name="top", size=11),
        Layout(name="middle"),
        Layout(name="bottom", size=9),
    )
    layout["middle"].split_row(
        Layout(name="procs", ratio=3),
        Layout(name="disks", ratio=2),
    )
    layout["top"].update(build_overview_panel(report))
    layout["procs"].update(Panel(build_processes_table(report.top_processes[:8], sort_by="memory"), border_style="blue"))
    layout["disks"].update(
        Panel(
            Group(build_disks_table(report.disks), build_network_table(report.network_interfaces[:4])),
            border_style="magenta",
        )
    )
    layout["bottom"].update(build_findings_panel(report.findings, report.overall_status))
    return layout


def report_to_json(report: SystemReport) -> str:
    """Serialize a SystemReport to formatted JSON."""
    return json.dumps(report.to_dict(), indent=2)


def report_to_markdown(report: SystemReport) -> str:
    """Render a SystemReport into a clean Markdown diagnostic document."""
    host = report.host
    cpu = report.cpu
    mem = report.memory

    lines = [
        f"# SysPulse Diagnostic Report — `{host.hostname}`",
        "",
        f"- **Generated (UTC):** {report.generated_at_iso}",
        f"- **Overall Health:** `{report.overall_status.upper()}`",
        f"- **OS:** {host.os_name} {host.os_release} ({host.machine})",
        f"- **Python:** {host.python_version}",
        f"- **Uptime:** {format_uptime(host.uptime_seconds)} (booted {host.boot_time_iso})",
        "",
        "## CPU & Memory",
        "",
        f"- **CPU Utilization:** {cpu.total_percent:.1f}% ({cpu.physical_cores} physical / {cpu.logical_cores} logical cores)",
        f"- **RAM Usage:** {mem.percent:.1f}% ({format_bytes(mem.used_bytes)} / {format_bytes(mem.total_bytes)})",
        f"- **Swap Usage:** {mem.swap_percent:.1f}% ({format_bytes(mem.swap_used_bytes)} / {format_bytes(mem.swap_total_bytes)})",
    ]
    if report.battery is not None:
        lines.append(
            f"- **Battery:** {report.battery.percent:.0f}% "
            f"({'Plugged in' if report.battery.power_plugged else 'Discharging'})"
        )

    lines.extend([
        "",
        "## Health Findings",
        "",
        "| Severity | Category | Message | Recommendation |",
        "| --- | --- | --- | --- |",
    ])
    for f in report.findings:
        lines.append(f"| {f.severity.upper()} | {f.category} | {f.message} | {f.recommendation} |")

    lines.extend([
        "",
        "## Disk Partitions",
        "",
        "| Mount | Device | FS | Used | Free | Total | Usage |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: |",
    ])
    for d in report.disks:
        lines.append(
            f"| `{d.mountpoint}` | `{d.device}` | {d.fstype} | "
            f"{format_bytes(d.used_bytes)} | {format_bytes(d.free_bytes)} | "
            f"{format_bytes(d.total_bytes)} | {d.percent:.1f}% |"
        )

    lines.extend([
        "",
        "## Top Processes (Memory)",
        "",
        "| PID | Name | Status | CPU % | MEM % | RSS |",
        "| ---: | --- | --- | ---: | ---: | ---: |",
    ])
    for p in report.top_processes:
        lines.append(
            f"| {p.pid} | `{p.name}` | {p.status} | {p.cpu_percent:.1f}% | "
            f"{p.memory_percent:.2f}% | {format_bytes(p.memory_rss_bytes)} |"
        )

    lines.extend([
        "",
        "## Listening Ports",
        "",
        "| Proto | Local Address | Port | PID | Process |",
        "| --- | --- | ---: | ---: | --- |",
    ])
    for lp in report.listening_ports[:30]:
        pid_str = str(lp.pid) if lp.pid is not None else "-"
        lines.append(f"| {lp.protocol} | `{lp.local_addr}` | {lp.port} | {pid_str} | `{lp.process_name}` |")

    lines.append("")
    return "\n".join(lines)
