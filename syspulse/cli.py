"""Command-line interface for SysPulse."""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from rich.console import Console
from rich.live import Live

from . import __version__
from .analyzer import diff_reports, evaluate_health
from .collectors import (
    collect_cpu_snapshot,
    collect_disks,
    collect_env_audit,
    collect_io_rates,
    collect_listening_ports,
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
from .models import HealthThresholds
from .reporter import (
    build_live_dashboard,
    diff_to_markdown,
    render_connections,
    render_diff,
    render_disks,
    render_doctor,
    render_env_audit,
    render_hogs,
    render_io_rates,
    render_network,
    render_ports,
    render_probe_results,
    render_process_detail,
    render_process_tree,
    render_processes,
    render_status,
    report_to_html,
    report_to_json,
    report_to_markdown,
)


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI parser and subcommands."""
    parser = argparse.ArgumentParser(
        prog="syspulse",
        description="SysPulse — System health, process, port, disk, and network diagnostic utility.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command")

    # status
    p_status = subparsers.add_parser("status", help="Show host, CPU, memory, disk, and health summary.")
    p_status.add_argument("--json", action="store_true", help="Output JSON instead of Rich tables.")

    # top
    p_top = subparsers.add_parser("top", help="List top processes by memory, CPU, or PID.")
    p_top.add_argument("--limit", type=int, default=15, help="Number of processes to display (default: 15).")
    p_top.add_argument("--sort", choices=("memory", "cpu", "pid"), default="memory", help="Sort order.")
    p_top.add_argument("--filter", dest="name_filter", default=None, help="Filter processes by substring.")
    p_top.add_argument("--json", action="store_true", help="Output JSON.")

    # ports
    p_ports = subparsers.add_parser("ports", help="Show active listening TCP/UDP ports and owning processes.")
    p_ports.add_argument("--port", type=int, default=None, help="Filter by specific port number.")
    p_ports.add_argument("--json", action="store_true", help="Output JSON.")

    # disk
    p_disk = subparsers.add_parser("disk", help="Show mounted disk partitions and utilization.")
    p_disk.add_argument("--all", action="store_true", help="Include pseudo/virtual filesystems.")
    p_disk.add_argument("--json", action="store_true", help="Output JSON.")

    # hogs
    p_hogs = subparsers.add_parser("hogs", help="Find the largest files or subdirectories under a path.")
    p_hogs.add_argument("path", nargs="?", default=".", help="Directory path to scan (default: current dir).")
    p_hogs.add_argument("--mode", choices=("files", "dirs"), default="files", help="Scan files or immediate folders.")
    p_hogs.add_argument("--top", type=int, default=15, help="Number of entries to show (default: 15).")
    p_hogs.add_argument("--min-mb", type=float, default=1.0, help="Minimum size in MB (default: 1.0).")
    p_hogs.add_argument("--json", action="store_true", help="Output JSON.")

    # net
    p_net = subparsers.add_parser("net", help="Show network interfaces, IPv4 addresses, and I/O counters.")
    p_net.add_argument("--json", action="store_true", help="Output JSON.")

    # doctor
    p_doc = subparsers.add_parser("doctor", help="Run threshold-based health checks (exit 0=ok, 1=warn, 2=crit).")
    p_doc.add_argument("--cpu-warn", type=float, default=80.0, help="CPU warning threshold %%.")
    p_doc.add_argument("--cpu-crit", type=float, default=95.0, help="CPU critical threshold %%.")
    p_doc.add_argument("--mem-warn", type=float, default=80.0, help="RAM warning threshold %%.")
    p_doc.add_argument("--mem-crit", type=float, default=95.0, help="RAM critical threshold %%.")
    p_doc.add_argument("--disk-warn", type=float, default=85.0, help="Disk warning threshold %%.")
    p_doc.add_argument("--disk-crit", type=float, default=95.0, help="Disk critical threshold %%.")
    p_doc.add_argument("--proc-mem-mb", type=float, default=1500.0, help="Single process RSS warning (MB).")
    p_doc.add_argument("--net-err-warn", type=int, default=50, help="Network interface packet error warning threshold.")
    p_doc.add_argument("--json", action="store_true", help="Output JSON.")

    # io
    p_io = subparsers.add_parser("io", help="Measure live disk and network I/O throughput rates.")
    p_io.add_argument("--interval", type=float, default=0.5, help="Sampling window in seconds (default: 0.5).")
    p_io.add_argument("--json", action="store_true", help="Output JSON.")

    # inspect
    p_insp = subparsers.add_parser("inspect", help="Inspect a running process in detail by PID or name.")
    p_insp.add_argument("target", help="PID (e.g. 1234) or process name substring (e.g. python).")
    p_insp.add_argument("--json", action="store_true", help="Output JSON.")

    # diff
    p_diff = subparsers.add_parser("diff", help="Compare two saved JSON reports or a baseline against live state.")
    p_diff.add_argument("before", help="Path to baseline SysPulse JSON report.")
    p_diff.add_argument("after", nargs="?", default=None, help="Path to newer JSON report (omit with --live).")
    p_diff.add_argument("--live", action="store_true", help="Compare baseline directly against live system state.")
    p_diff.add_argument("--format", choices=("rich", "markdown", "md", "json"), default="rich", help="Output format.")
    p_diff.add_argument("--json", action="store_true", help="Output JSON (shorthand for --format json).")

    # watch
    p_watch = subparsers.add_parser("watch", help="Launch live auto-refreshing terminal dashboard.")
    p_watch.add_argument("--interval", type=float, default=1.5, help="Refresh interval in seconds (default: 1.5).")
    p_watch.add_argument("--iterations", type=int, default=0, help="Stop after N refreshes (0 = run until Ctrl+C).")

    # report
    p_rep = subparsers.add_parser("report", help="Export a full system diagnostic report (JSON, Markdown, or HTML).")
    p_rep.add_argument("--format", choices=("json", "md", "markdown", "html"), default="markdown", help="Output format.")
    p_rep.add_argument("--output", "-o", default=None, help="Write report to file instead of stdout.")
    p_rep.add_argument("--top", type=int, default=15, help="Number of top processes in report.")

    # tree
    p_tree = subparsers.add_parser("tree", help="Visualize running processes as a parent-child hierarchy tree.")
    p_tree.add_argument("--root", default=None, help="Optional root PID or process name substring.")
    p_tree.add_argument("--filter", dest="name_filter", default=None, help="Filter tree branches by process name/PID.")
    p_tree.add_argument("--depth", type=int, default=None, help="Maximum tree depth to display.")
    p_tree.add_argument("--json", action="store_true", help="Output JSON.")

    # connections
    p_conn = subparsers.add_parser("connections", help="Inspect active TCP/UDP network connections and socket states.")
    p_conn.add_argument("--state", default=None, help="Filter by socket state (e.g. ESTABLISHED, CLOSE_WAIT, LISTEN).")
    p_conn.add_argument("--port", type=int, default=None, help="Filter by local or remote port number.")
    p_conn.add_argument("--process", dest="process_filter", default=None, help="Filter by owning process name.")
    p_conn.add_argument("--limit", type=int, default=100, help="Maximum number of connections to display (default: 100).")
    p_conn.add_argument("--json", action="store_true", help="Output JSON.")

    # probe
    p_probe = subparsers.add_parser("probe", help="Probe DNS hostnames, TCP host:port endpoints, or HTTP(S) URLs.")
    p_probe.add_argument("targets", nargs="+", help="One or more targets (host, host:port, or http(s)://url).")
    p_probe.add_argument("--timeout", type=float, default=3.0, help="Per-probe timeout in seconds (default: 3.0).")
    p_probe.add_argument("--json", action="store_true", help="Output JSON.")

    # env
    p_env = subparsers.add_parser("env", help="Audit PATH integrity and inspect redacted environment variables.")
    p_env.add_argument("--filter", dest="name_filter", default=None, help="Filter environment variables by substring.")
    p_env.add_argument("--vars", action="store_true", help="Include the environment variable table in terminal output.")
    p_env.add_argument("--json", action="store_true", help="Output JSON.")

    return parser


def _print_json(payload: object) -> None:
    print(json.dumps(payload, indent=2))


def main(argv: Sequence[str] | None = None, console: Console | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.command or "status"
    out = console or Console()

    if cmd == "status":
        report = collect_system_report()
        if getattr(args, "json", False):
            print(report_to_json(report))
        else:
            render_status(report, out)
        return 0

    if cmd == "top":
        procs = collect_top_processes(limit=args.limit, sort_by=args.sort, name_filter=args.name_filter)
        if args.json:
            _print_json([asdict(p) for p in procs])
        else:
            render_processes(procs, out, sort_by=args.sort)
        return 0

    if cmd == "ports":
        ports = collect_listening_ports(port_filter=args.port)
        if args.json:
            _print_json([asdict(p) for p in ports])
        else:
            render_ports(ports, out)
        return 0

    if cmd == "disk":
        disks = collect_disks(include_all=args.all)
        if args.json:
            _print_json([asdict(d) for d in disks])
        else:
            render_disks(disks, out)
        return 0

    if cmd == "hogs":
        min_bytes = int(max(0.0, args.min_mb) * 1024 * 1024)
        try:
            items = scan_disk_hogs(args.path, top_n=args.top, min_size_bytes=min_bytes, mode=args.mode)
        except FileNotFoundError as exc:
            out.print(f"[bold red]Error:[/bold red] {exc}")
            return 2
        if args.json:
            _print_json([asdict(i) for i in items])
        else:
            render_hogs(items, str(Path(args.path).expanduser().resolve()), out)
        return 0

    if cmd == "net":
        interfaces = collect_network_interfaces()
        if args.json:
            _print_json([asdict(i) for i in interfaces])
        else:
            render_network(interfaces, out)
        return 0

    if cmd == "doctor":
        thresholds = HealthThresholds(
            cpu_warn=args.cpu_warn,
            cpu_crit=max(args.cpu_crit, args.cpu_warn),
            mem_warn=args.mem_warn,
            mem_crit=max(args.mem_crit, args.mem_warn),
            disk_warn=args.disk_warn,
            disk_crit=max(args.disk_crit, args.disk_warn),
            proc_mem_warn_mb=args.proc_mem_mb,
            net_err_warn=max(1, args.net_err_warn),
        )
        cpu = collect_cpu_snapshot(interval=0.2)
        mem = collect_memory_snapshot()
        disks = collect_disks()
        procs = collect_top_processes(limit=25, sort_by="memory", sample_interval=0.1)
        ifaces = collect_network_interfaces()
        findings, overall = evaluate_health(
            cpu=cpu,
            memory=mem,
            disks=disks,
            processes=procs,
            thresholds=thresholds,
            network_interfaces=ifaces,
        )
        if args.json:
            _print_json({"overall_status": overall, "findings": [asdict(f) for f in findings]})
        else:
            render_doctor(findings, overall, out)
        return 0 if overall == "ok" else (1 if overall == "warning" else 2)

    if cmd == "io":
        io_snap = collect_io_rates(interval=args.interval)
        if args.json:
            _print_json(asdict(io_snap))
        else:
            render_io_rates(io_snap, out)
        return 0

    if cmd == "inspect":
        try:
            detail = collect_process_detail(args.target)
        except (LookupError, PermissionError) as exc:
            out.print(f"[bold red]Error:[/bold red] {exc}")
            return 2
        if args.json:
            _print_json(asdict(detail))
        else:
            render_process_detail(detail, out)
        return 0

    if cmd == "diff":
        before_path = Path(args.before)
        if not before_path.exists():
            out.print(f"[bold red]Error:[/bold red] Baseline file not found: {before_path}")
            return 2
        try:
            before_data = json.loads(before_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            out.print(f"[bold red]Error reading baseline:[/bold red] {exc}")
            return 2

        if args.live:
            after_data = collect_system_report(cpu_interval=0.1)
        elif args.after:
            after_path = Path(args.after)
            if not after_path.exists():
                out.print(f"[bold red]Error:[/bold red] Comparison file not found: {after_path}")
                return 2
            try:
                after_data = json.loads(after_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                out.print(f"[bold red]Error reading comparison file:[/bold red] {exc}")
                return 2
        else:
            out.print("[bold red]Error:[/bold red] Provide a second JSON report path or pass --live.")
            return 2

        diff_result = diff_reports(before_data, after_data)
        fmt = "json" if args.json else args.format
        if fmt == "json":
            _print_json(asdict(diff_result))
        elif fmt in ("md", "markdown"):
            print(diff_to_markdown(diff_result))
        else:
            render_diff(diff_result, out)
        return 0

    if cmd == "watch":
        interval = max(0.3, float(args.interval))
        iterations = max(0, int(args.iterations))
        count = 0
        try:
            with Live(build_live_dashboard(collect_system_report(cpu_interval=0.1)), console=out, refresh_per_second=2) as live:
                while True:
                    count += 1
                    if iterations and count >= iterations:
                        break
                    time.sleep(interval)
                    live.update(build_live_dashboard(collect_system_report(cpu_interval=0.1)))
        except KeyboardInterrupt:
            pass
        return 0

    if cmd == "report":
        report = collect_system_report(top_n=args.top)
        if args.format == "json":
            content = report_to_json(report)
        elif args.format == "html":
            content = report_to_html(report)
        else:
            content = report_to_markdown(report)
        if args.output:
            target = Path(args.output)
            target.write_text(content, encoding="utf-8")
            out.print(f"[green]Report written to[/green] {target.resolve()}")
        else:
            print(content)
        return 0

    if cmd == "tree":
        try:
            nodes = collect_process_tree(root=args.root, name_filter=args.name_filter, max_depth=args.depth)
        except LookupError as exc:
            out.print(f"[bold red]Error:[/bold red] {exc}")
            return 2
        if args.json:
            _print_json([asdict(n) for n in nodes])
        else:
            render_process_tree(nodes, out)
        return 0

    if cmd == "connections":
        conn_report = collect_network_connections(
            state_filter=args.state,
            port_filter=args.port,
            process_filter=args.process_filter,
            limit=args.limit,
        )
        if args.json:
            _print_json(asdict(conn_report))
        else:
            render_connections(conn_report, out)
        return 0

    if cmd == "probe":
        results = probe_targets(args.targets, timeout=args.timeout)
        if args.json:
            _print_json([asdict(r) for r in results])
        else:
            render_probe_results(results, out)
        return 0 if all(r.ok for r in results) else 1

    if cmd == "env":
        audit = collect_env_audit(name_filter=args.name_filter)
        if args.json:
            _print_json(asdict(audit))
        else:
            render_env_audit(audit, out, show_vars=bool(args.vars or args.name_filter))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
