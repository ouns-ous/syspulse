"""Rich terminal renderers and JSON/Markdown diagnostic exporters."""

from __future__ import annotations

import html
import json
from typing import Iterable

from rich import box
from rich.console import Console, Group
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from .models import (
    ConnectionReport,
    DiskPartition,
    EnvAudit,
    HealthFinding,
    IoSnapshot,
    LargeItem,
    ListeningPort,
    NetworkInterfaceStats,
    ProbeResult,
    ProcessDetail,
    ProcessInfo,
    ProcessTreeNode,
    ReportDiff,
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


def format_signed_bytes(num_bytes: int) -> str:
    """Format signed byte deltas with leading + or -."""
    if num_bytes == 0:
        return "0 B"
    sign = "+" if num_bytes > 0 else "-"
    return f"{sign}{format_bytes(abs(num_bytes))}"


def format_rate(bytes_per_sec: float) -> str:
    """Format throughput in bytes/sec into IEC rate strings."""
    return f"{format_bytes(int(round(max(0.0, bytes_per_sec))))}/s"


def render_io_rates(io_snap: IoSnapshot, console: Console) -> None:
    """Render disk and network live I/O throughput tables."""
    if io_snap.disk is not None:
        d = io_snap.disk
        disk_table = Table(
            title=f"Disk I/O Throughput ({io_snap.interval_seconds:.2f}s sample)",
            box=box.SIMPLE_HEAVY,
            expand=True,
        )
        disk_table.add_column("Read Speed", justify="right", style="cyan")
        disk_table.add_column("Write Speed", justify="right", style="yellow")
        disk_table.add_column("Read IOPS", justify="right")
        disk_table.add_column("Write IOPS", justify="right")
        disk_table.add_row(
            format_rate(d.read_bytes_per_sec),
            format_rate(d.write_bytes_per_sec),
            f"{d.read_count_per_sec:.1f}/s",
            f"{d.write_count_per_sec:.1f}/s",
        )
        console.print(disk_table)
    else:
        console.print("[yellow]Disk I/O counters are unavailable on this host.[/yellow]")

    net_table = Table(
        title=f"Network Throughput ({io_snap.interval_seconds:.2f}s sample)",
        box=box.SIMPLE_HEAVY,
        expand=True,
    )
    net_table.add_column("Interface", style="bold")
    net_table.add_column("RX Rate", justify="right", style="green")
    net_table.add_column("TX Rate", justify="right", style="magenta")
    net_table.add_column("RX pkt/s", justify="right", style="dim")
    net_table.add_column("TX pkt/s", justify="right", style="dim")

    for iface in io_snap.network:
        net_table.add_row(
            iface.name,
            format_rate(iface.rx_bytes_per_sec),
            format_rate(iface.tx_bytes_per_sec),
            f"{iface.rx_packets_per_sec:.1f}",
            f"{iface.tx_packets_per_sec:.1f}",
        )
    console.print(net_table)


def render_process_detail(detail: ProcessDetail, console: Console) -> None:
    """Render deep process inspection panel and child table."""
    grid = Table.grid(expand=True, padding=(0, 2))
    grid.add_column(style="bold cyan", width=16)
    grid.add_column()

    grid.add_row("Process", f"{detail.name} (PID {detail.pid}, status: {detail.status})")
    grid.add_row("Parent", f"{detail.parent_name} (PPID {detail.ppid})" if detail.ppid else "-")
    grid.add_row("User", detail.username)
    grid.add_row("Started (UTC)", detail.create_time_iso)
    grid.add_row("CPU / Threads", f"{detail.cpu_percent:.1f}% across {detail.num_threads} threads")
    grid.add_row(
        "Memory",
        f"{detail.memory_percent:.2f}% | RSS {format_bytes(detail.memory_rss_bytes)} | VMS {format_bytes(detail.memory_vms_bytes)}",
    )
    grid.add_row("Executable", detail.exe)
    grid.add_row("Working Dir", detail.cwd)
    grid.add_row("Command Line", " ".join(detail.cmdline) if detail.cmdline else "-")
    grid.add_row(
        "Handles / Net",
        f"Open files: {detail.open_files_count if detail.open_files_count is not None else 'N/A'} | "
        f"Sockets: {detail.connections_count if detail.connections_count is not None else 'N/A'}",
    )

    console.print(Panel(grid, title=f"Process Inspector — PID {detail.pid}", border_style="cyan", box=box.ROUNDED))

    if detail.children:
        child_table = Table(title=f"Child Processes ({len(detail.children)})", box=box.SIMPLE_HEAVY, expand=True)
        child_table.add_column("PID", justify="right", style="cyan")
        child_table.add_column("Name", style="bold")
        child_table.add_column("Status", style="dim")
        for child in detail.children:
            child_table.add_row(str(child.pid), child.name, child.status)
        console.print(child_table)


def _signed_float(value: float, suffix: str = "%") -> str:
    sign = "+" if value > 0 else ""
    return f"{sign}{value:.1f}{suffix}"


def render_diff(diff: ReportDiff, console: Console) -> None:
    """Render a Rich comparison summary between two SysPulse reports."""
    grid = Table.grid(expand=True, padding=(0, 2))
    grid.add_column(style="bold cyan", width=18)
    grid.add_column()
    grid.add_row("Host", diff.hostname)
    grid.add_row("Window", f"{diff.before_iso}  ->  {diff.after_iso}")
    grid.add_row("CPU Delta", _signed_float(diff.cpu_delta_percent))
    grid.add_row(
        "Memory Delta",
        f"{_signed_float(diff.mem_delta_percent)} ({format_signed_bytes(diff.mem_used_delta_bytes)})",
    )
    grid.add_row("Swap Delta", _signed_float(diff.swap_delta_percent))
    console.print(Panel(grid, title="SysPulse Baseline Diff", border_style="magenta", box=box.ROUNDED))

    if diff.disk_deltas:
        disk_table = Table(title="Disk Changes", box=box.SIMPLE_HEAVY, expand=True)
        disk_table.add_column("Mount", style="bold")
        disk_table.add_column("Used Delta", justify="right")
        disk_table.add_column("Free Delta", justify="right")
        disk_table.add_column("Usage Delta", justify="right")
        for d in diff.disk_deltas:
            disk_table.add_row(
                d.mountpoint,
                format_signed_bytes(d.used_delta_bytes),
                format_signed_bytes(d.free_delta_bytes),
                _signed_float(d.percent_delta),
            )
        console.print(disk_table)

    if diff.opened_ports or diff.closed_ports:
        port_table = Table(title="Listening Port Changes", box=box.SIMPLE_HEAVY, expand=True)
        port_table.add_column("Change", width=8)
        port_table.add_column("Proto", style="cyan")
        port_table.add_column("Address")
        port_table.add_column("Port", justify="right")
        port_table.add_column("Process")
        for p in diff.opened_ports:
            port_table.add_row(
                Text("OPENED", style="bold green"),
                str(p.get("protocol", "")),
                str(p.get("local_addr", "")),
                str(p.get("port", "")),
                str(p.get("process_name", "-")),
            )
        for p in diff.closed_ports:
            port_table.add_row(
                Text("CLOSED", style="bold red"),
                str(p.get("protocol", "")),
                str(p.get("local_addr", "")),
                str(p.get("port", "")),
                str(p.get("process_name", "-")),
            )
        console.print(port_table)

    if diff.process_deltas:
        proc_table = Table(title="Process Footprint Deltas", box=box.SIMPLE_HEAVY, expand=True)
        proc_table.add_column("PID", justify="right", style="cyan")
        proc_table.add_column("Name", style="bold")
        proc_table.add_column("RSS Delta", justify="right")
        proc_table.add_column("CPU Delta", justify="right")
        for p in diff.process_deltas[:12]:
            proc_table.add_row(
                str(p.pid),
                p.name,
                format_signed_bytes(p.rss_delta_bytes),
                _signed_float(p.cpu_delta),
            )
        console.print(proc_table)

    if diff.network_deltas:
        net_table = Table(title="Network Traffic Deltas", box=box.SIMPLE_HEAVY, expand=True)
        net_table.add_column("Interface", style="bold")
        net_table.add_column("RX Delta", justify="right", style="green")
        net_table.add_column("TX Delta", justify="right", style="magenta")
        net_table.add_column("Error Delta", justify="right")
        for n in diff.network_deltas:
            net_table.add_row(
                n.name,
                format_signed_bytes(n.rx_delta_bytes),
                format_signed_bytes(n.tx_delta_bytes),
                f"{n.err_delta:+d}" if n.err_delta else "0",
            )
        console.print(net_table)


def diff_to_markdown(diff: ReportDiff) -> str:
    """Render a ReportDiff as a Markdown summary."""
    lines = [
        f"# SysPulse Baseline Diff — `{diff.hostname}`",
        "",
        f"- **Before (UTC):** {diff.before_iso}",
        f"- **After (UTC):** {diff.after_iso}",
        f"- **CPU Delta:** {_signed_float(diff.cpu_delta_percent)}",
        f"- **Memory Delta:** {_signed_float(diff.mem_delta_percent)} ({format_signed_bytes(diff.mem_used_delta_bytes)})",
        f"- **Swap Delta:** {_signed_float(diff.swap_delta_percent)}",
        "",
        "## Disk Deltas",
        "",
        "| Mount | Used Delta | Free Delta | Usage Delta |",
        "| --- | ---: | ---: | ---: |",
    ]
    for d in diff.disk_deltas:
        lines.append(
            f"| `{d.mountpoint}` | {format_signed_bytes(d.used_delta_bytes)} | "
            f"{format_signed_bytes(d.free_delta_bytes)} | {_signed_float(d.percent_delta)} |"
        )

    lines.extend(["", "## Listening Port Changes", ""])
    if not diff.opened_ports and not diff.closed_ports:
        lines.append("- No listening port changes detected.")
    else:
        for p in diff.opened_ports:
            lines.append(
                f"- **OPENED** `{p.get('protocol')}` `{p.get('local_addr')}:{p.get('port')}` (`{p.get('process_name', '-')}`)"
            )
        for p in diff.closed_ports:
            lines.append(
                f"- **CLOSED** `{p.get('protocol')}` `{p.get('local_addr')}:{p.get('port')}` (`{p.get('process_name', '-')}`)"
            )
    lines.append("")
    return "\n".join(lines)


def report_to_html(report: SystemReport) -> str:
    """Render a SystemReport into a self-contained dark-mode HTML diagnostic report."""
    esc = html.escape
    host = report.host
    cpu = report.cpu
    mem = report.memory

    badge_colors = {
        "ok": "#22c55e",
        "warning": "#f59e0b",
        "critical": "#ef4444",
    }
    status_color = badge_colors.get(report.overall_status, "#94a3b8")

    def _bar_html(pct: float) -> str:
        clamped = max(0.0, min(100.0, pct))
        fill_color = "#ef4444" if clamped >= 90 else ("#f59e0b" if clamped >= 75 else "#38bdf8")
        return (
            f'<div class="bar-wrap"><div class="bar-fill" style="width:{clamped:.1f}%;background:{fill_color};"></div></div>'
            f'<span class="mono">{clamped:.1f}%</span>'
        )

    findings_rows = "\n".join(
        f"<tr><td><span class='pill pill-{esc(f.severity)}'>{esc(f.severity.upper())}</span></td>"
        f"<td>{esc(f.category)}</td><td>{esc(f.message)}</td><td>{esc(f.recommendation)}</td></tr>"
        for f in report.findings
    )

    disk_rows = "\n".join(
        f"<tr><td class='mono'>{esc(d.mountpoint)}</td><td class='mono'>{esc(d.device)}</td><td>{esc(d.fstype)}</td>"
        f"<td class='num'>{esc(format_bytes(d.used_bytes))}</td><td class='num'>{esc(format_bytes(d.free_bytes))}</td>"
        f"<td class='num'>{esc(format_bytes(d.total_bytes))}</td><td>{_bar_html(d.percent)}</td></tr>"
        for d in report.disks
    )

    proc_rows = "\n".join(
        f"<tr><td class='num mono'>{p.pid}</td><td>{esc(p.name)}</td><td>{esc(p.status)}</td>"
        f"<td class='num'>{p.cpu_percent:.1f}%</td><td class='num'>{p.memory_percent:.2f}%</td>"
        f"<td class='num'>{esc(format_bytes(p.memory_rss_bytes))}</td><td class='num'>{p.num_threads}</td></tr>"
        for p in report.top_processes
    )

    port_rows = "\n".join(
        f"<tr><td>{esc(lp.protocol)}</td><td class='mono'>{esc(lp.local_addr)}</td><td class='num mono'>{lp.port}</td>"
        f"<td class='num mono'>{lp.pid if lp.pid is not None else '-'}</td><td>{esc(lp.process_name)}</td></tr>"
        for lp in report.listening_ports[:40]
    )

    net_rows = "\n".join(
        f"<tr><td>{esc(n.name)}</td><td>{'UP' if n.is_up else 'DOWN'}</td>"
        f"<td class='mono'>{esc(', '.join(n.ipv4_addresses) or '-')}</td>"
        f"<td class='num'>{esc(format_bytes(n.bytes_recv))}</td><td class='num'>{esc(format_bytes(n.bytes_sent))}</td>"
        f"<td class='num'>{n.errin + n.errout}</td></tr>"
        for n in report.network_interfaces
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SysPulse Diagnostic Report — {esc(host.hostname)}</title>
<style>
  :root {{ color-scheme: dark; --bg:#0b1120; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; }}
  body {{ margin:0; padding:28px; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
  .container {{ max-width:1180px; margin:0 auto; }}
  .header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:16px; margin-bottom:24px; }}
  h1 {{ margin:0; font-size:1.65rem; }}
  .meta {{ color:var(--muted); font-size:0.9rem; }}
  .status-badge {{ padding:6px 14px; border-radius:999px; font-weight:700; font-size:0.85rem; background:{status_color}22; color:{status_color}; border:1px solid {status_color}; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:16px; margin-bottom:24px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }}
  .card h2 {{ margin:0 0 8px 0; font-size:0.85rem; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); }}
  .big {{ font-size:1.45rem; font-weight:700; margin-bottom:8px; }}
  .bar-wrap {{ display:inline-block; width:110px; height:8px; background:#1f2937; border-radius:999px; overflow:hidden; vertical-align:middle; margin-right:8px; }}
  .bar-fill {{ height:100%; border-radius:999px; }}
  section {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; margin-bottom:20px; overflow-x:auto; }}
  section h3 {{ margin:0 0 12px 0; font-size:1.05rem; color:var(--accent); }}
  table {{ width:100%; border-collapse:collapse; font-size:0.9rem; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); }}
  th {{ color:var(--muted); font-weight:600; }}
  .num {{ text-align:right; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }}
  .pill {{ padding:2px 8px; border-radius:6px; font-size:0.75rem; font-weight:700; }}
  .pill-ok {{ background:#22c55e22; color:#4ade80; }}
  .pill-warning {{ background:#f59e0b22; color:#fbbf24; }}
  .pill-critical {{ background:#ef444422; color:#f87171; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1>SysPulse Diagnostic Report &mdash; {esc(host.hostname)}</h1>
      <div class="meta">{esc(host.os_name)} {esc(host.os_release)} ({esc(host.machine)}) &bull; Python {esc(host.python_version)} &bull; Uptime {esc(format_uptime(host.uptime_seconds))} &bull; Generated {esc(report.generated_at_iso)}</div>
    </div>
    <div class="status-badge">STATUS: {esc(report.overall_status.upper())}</div>
  </div>
  <div class="cards">
    <div class="card"><h2>CPU</h2><div class="big">{cpu.total_percent:.1f}%</div>{_bar_html(cpu.total_percent)}<div class="meta">{cpu.physical_cores}P / {cpu.logical_cores}L cores</div></div>
    <div class="card"><h2>Memory</h2><div class="big">{mem.percent:.1f}%</div>{_bar_html(mem.percent)}<div class="meta">{esc(format_bytes(mem.used_bytes))} / {esc(format_bytes(mem.total_bytes))}</div></div>
    <div class="card"><h2>Swap</h2><div class="big">{mem.swap_percent:.1f}%</div>{_bar_html(mem.swap_percent)}<div class="meta">{esc(format_bytes(mem.swap_used_bytes))} / {esc(format_bytes(mem.swap_total_bytes))}</div></div>
    <div class="card"><h2>Listening Ports</h2><div class="big">{len(report.listening_ports)}</div><div class="meta">{len(report.disks)} disk(s) &bull; {len(report.network_interfaces)} interface(s)</div></div>
  </div>
  <section><h3>Health Findings</h3><table><thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Recommendation</th></tr></thead><tbody>{findings_rows}</tbody></table></section>
  <section><h3>Disk Partitions</h3><table><thead><tr><th>Mount</th><th>Device</th><th>FS</th><th class="num">Used</th><th class="num">Free</th><th class="num">Total</th><th>Usage</th></tr></thead><tbody>{disk_rows}</tbody></table></section>
  <section><h3>Top Processes</h3><table><thead><tr><th class="num">PID</th><th>Name</th><th>Status</th><th class="num">CPU %</th><th class="num">MEM %</th><th class="num">RSS</th><th class="num">Threads</th></tr></thead><tbody>{proc_rows}</tbody></table></section>
  <section><h3>Listening Ports</h3><table><thead><tr><th>Proto</th><th>Address</th><th class="num">Port</th><th class="num">PID</th><th>Process</th></tr></thead><tbody>{port_rows}</tbody></table></section>
  <section><h3>Network Interfaces</h3><table><thead><tr><th>Interface</th><th>State</th><th>IPv4</th><th class="num">RX</th><th class="num">TX</th><th class="num">Errors</th></tr></thead><tbody>{net_rows}</tbody></table></section>
</div>
</body>
</html>
"""


def render_process_tree(nodes: list[ProcessTreeNode], console: Console) -> None:
    """Render hierarchical process tree with Rich Tree."""
    if not nodes:
        console.print("[yellow]No matching processes found.[/yellow]")
        return

    def _node_label(node: ProcessTreeNode) -> Text:
        label = Text()
        label.append(f"{node.name}", style="bold white")
        label.append(f" (PID {node.pid})", style="cyan")
        label.append(f" [{node.status}]", style="dim")
        rss_style = "bold yellow" if node.memory_rss_bytes >= 256 * 1024 * 1024 else "green"
        label.append(f"  RSS {format_bytes(node.memory_rss_bytes)}", style=rss_style)
        if node.cpu_percent > 0:
            label.append(f"  CPU {node.cpu_percent:.1f}%", style="magenta")
        return label

    def _attach(branch: Tree, node: ProcessTreeNode) -> None:
        child_branch = branch.add(_node_label(node))
        for child in node.children:
            _attach(child_branch, child)

    tree = Tree("[bold cyan]Process Hierarchy[/bold cyan]")
    for root_node in nodes:
        _attach(tree, root_node)
    console.print(tree)


def render_connections(conn_report: ConnectionReport, console: Console) -> None:
    """Render socket state summary and active network connections table."""
    summary_parts = [f"{state}: {count}" for state, count in conn_report.state_counts.items()]
    summary_line = " | ".join(summary_parts) if summary_parts else "No active connections"
    console.print(
        Panel(
            f"[bold]Matched Sockets:[/bold] {conn_report.total_count}  ([dim]{summary_line}[/dim])",
            title="Active Network Connections",
            border_style="cyan",
            box=box.ROUNDED,
        )
    )

    table = Table(box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("Proto", style="cyan", width=6)
    table.add_column("Local Endpoint", style="bold")
    table.add_column("Remote Endpoint")
    table.add_column("State", width=13)
    table.add_column("PID", justify="right", width=8)
    table.add_column("Process", style="green")

    state_colors = {
        "ESTABLISHED": "bold green",
        "CLOSE_WAIT": "bold yellow",
        "TIME_WAIT": "dim",
        "LISTEN": "cyan",
    }

    for c in conn_report.connections:
        local_ep = f"{c.local_addr}:{c.local_port}"
        remote_ep = f"{c.remote_addr}:{c.remote_port}" if c.remote_port is not None else "-"
        st_text = Text(c.status, style=state_colors.get(c.status, "white"))
        table.add_row(
            c.protocol,
            local_ep,
            remote_ep,
            st_text,
            str(c.pid) if c.pid is not None else "-",
            c.process_name,
        )
    console.print(table)


def render_probe_results(results: list[ProbeResult], console: Console) -> None:
    """Render DNS, TCP, and HTTP connectivity probe outcomes."""
    table = Table(title="Connectivity & Latency Probes", box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("Result", width=8)
    table.add_column("Type", style="cyan", width=6)
    table.add_column("Target", style="bold")
    table.add_column("Resolved IPs", style="dim")
    table.add_column("Latency", justify="right", width=11)
    table.add_column("Details")

    for res in results:
        badge = Text("PASS", style="bold green") if res.ok else Text("FAIL", style="bold red")
        ips = ", ".join(res.resolved_ips[:3]) if res.resolved_ips else "-"
        if len(res.resolved_ips) > 3:
            ips += f" (+{len(res.resolved_ips) - 3})"
        if res.error:
            detail = Text(res.error, style="red")
        elif res.status_code is not None:
            detail = Text(f"HTTP {res.status_code}", style="green")
        elif res.kind == "tcp":
            detail = Text(f"Connected to {res.host}:{res.port}", style="green")
        else:
            detail = Text(f"{len(res.resolved_ips)} address(es)", style="green")
        table.add_row(badge, res.kind.upper(), res.target, ips, f"{res.latency_ms:.2f} ms", detail)
    console.print(table)


def render_env_audit(audit: EnvAudit, console: Console, show_vars: bool = False) -> None:
    """Render runtime environment summary, PATH integrity checks, and optional env vars."""
    grid = Table.grid(expand=True, padding=(0, 2))
    grid.add_column(style="bold cyan", width=18)
    grid.add_column()
    grid.add_row("Python", audit.python_executable)
    grid.add_row("Virtual Env", audit.virtual_env or "-")
    grid.add_row("Working Dir", audit.cwd)
    grid.add_row(
        "PATH Summary",
        f"{len(audit.path_entries)} entries | "
        f"Missing/Invalid: {audit.missing_path_count} | "
        f"Duplicates: {audit.duplicate_path_count}",
    )
    grid.add_row(
        "Variables",
        f"{len(audit.variables)} shown ({audit.redacted_count} sensitive value(s) redacted)",
    )
    console.print(Panel(grid, title="Environment & PATH Audit", border_style="cyan", box=box.ROUNDED))

    path_table = Table(title="PATH Entries", box=box.SIMPLE_HEAVY, expand=True)
    path_table.add_column("#", justify="right", style="dim", width=4)
    path_table.add_column("Status", width=14)
    path_table.add_column("Directory")
    for entry in audit.path_entries:
        if not entry.exists:
            status_txt = Text("MISSING", style="bold red")
        elif not entry.is_dir:
            status_txt = Text("NOT A DIR", style="bold yellow")
        elif entry.duplicate_of is not None:
            status_txt = Text(f"DUP (#{entry.duplicate_of})", style="yellow")
        else:
            status_txt = Text("OK", style="green")
        path_table.add_row(str(entry.index), status_txt, entry.path)
    console.print(path_table)

    if show_vars and audit.variables:
        var_table = Table(title="Environment Variables (Redacted)", box=box.SIMPLE_HEAVY, expand=True)
        var_table.add_column("Name", style="bold cyan")
        var_table.add_column("Value")
        for key, val in audit.variables.items():
            val_style = "dim italic" if val == "***REDACTED***" else ""
            var_table.add_row(key, Text(val, style=val_style))
        console.print(var_table)
