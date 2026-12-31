"""Cross-platform system metric collectors powered by psutil and stdlib."""

from __future__ import annotations

import os
import platform
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

import psutil

from .analyzer import evaluate_health
from .models import (
    BatterySnapshot,
    ChildProcessSummary,
    ConnectionReport,
    CpuSnapshot,
    DiskIoRate,
    DiskPartition,
    EnvAudit,
    HealthThresholds,
    HostInfo,
    IoSnapshot,
    LargeItem,
    ListeningPort,
    MemorySnapshot,
    NetIoRate,
    NetworkConnectionInfo,
    NetworkInterfaceStats,
    PathEntryStatus,
    ProbeResult,
    ProcessDetail,
    ProcessInfo,
    ProcessTreeNode,
    SystemReport,
)


def _utc_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.isoformat(timespec="seconds")


def collect_host_info() -> HostInfo:
    """Collect host identity, OS release, Python version, and uptime."""
    boot_ts = psutil.boot_time()
    uptime = max(0.0, time.time() - boot_ts)
    return HostInfo(
        hostname=socket.gethostname(),
        os_name=platform.system(),
        os_release=platform.release(),
        machine=platform.machine(),
        python_version=platform.python_version(),
        boot_time_iso=_utc_iso(boot_ts),
        uptime_seconds=uptime,
    )


def collect_cpu_snapshot(interval: float = 0.2) -> CpuSnapshot:
    """Collect CPU utilization, core counts, frequency, and load average."""
    per_core = psutil.cpu_percent(interval=interval, percpu=True)
    total = round(sum(per_core) / len(per_core), 1) if per_core else float(psutil.cpu_percent(interval=None))
    try:
        freq = psutil.cpu_freq()
        freq_mhz = round(freq.current, 1) if freq and freq.current else None
    except (RuntimeError, OSError, NotImplementedError):
        freq_mhz = None

    load_avg: tuple[float, float, float] | None = None
    if hasattr(os, "getloadavg"):
        try:
            raw = os.getloadavg()
            load_avg = (round(raw[0], 2), round(raw[1], 2), round(raw[2], 2))
        except OSError:
            load_avg = None

    return CpuSnapshot(
        physical_cores=psutil.cpu_count(logical=False) or 1,
        logical_cores=psutil.cpu_count(logical=True) or 1,
        total_percent=total,
        per_core_percent=[round(v, 1) for v in per_core],
        freq_mhz=freq_mhz,
        load_avg=load_avg,
    )


def collect_memory_snapshot() -> MemorySnapshot:
    """Collect physical RAM and swap memory metrics."""
    vm = psutil.virtual_memory()
    try:
        sm = psutil.swap_memory()
        swap_total = int(sm.total)
        swap_used = int(sm.used)
        swap_pct = round(float(sm.percent), 1)
    except (RuntimeError, OSError):
        # Windows PDH performance counters may be disabled on some systems
        swap_total = 0
        swap_used = 0
        swap_pct = 0.0
    return MemorySnapshot(
        total_bytes=vm.total,
        available_bytes=vm.available,
        used_bytes=vm.used,
        percent=round(vm.percent, 1),
        swap_total_bytes=swap_total,
        swap_used_bytes=swap_used,
        swap_percent=swap_pct,
    )


def collect_battery_snapshot() -> BatterySnapshot | None:
    """Collect battery percentage and plug state, or None on desktops/VMs."""
    try:
        batt = psutil.sensors_battery()
    except Exception:
        return None
    if batt is None:
        return None
    secs = None
    if batt.secsleft not in (psutil.POWER_TIME_UNLIMITED, psutil.POWER_TIME_UNKNOWN) and batt.secsleft >= 0:
        secs = int(batt.secsleft)
    return BatterySnapshot(
        percent=round(float(batt.percent), 1),
        power_plugged=bool(batt.power_plugged),
        secs_left=secs,
    )


def collect_disks(include_all: bool = False) -> list[DiskPartition]:
    """Collect mounted disk partitions and usage stats."""
    partitions: list[DiskPartition] = []
    for part in psutil.disk_partitions(all=include_all):
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue
        partitions.append(
            DiskPartition(
                device=part.device,
                mountpoint=part.mountpoint,
                fstype=part.fstype or "unknown",
                total_bytes=usage.total,
                used_bytes=usage.used,
                free_bytes=usage.free,
                percent=round(usage.percent, 1),
            )
        )
    return partitions


def collect_top_processes(
    limit: int = 15,
    sort_by: str = "memory",
    sample_interval: float = 0.15,
    name_filter: str | None = None,
) -> list[ProcessInfo]:
    """Collect running processes sorted by 'memory', 'cpu', or 'pid'."""
    procs_cache: list[psutil.Process] = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            proc.cpu_percent(interval=None)
            procs_cache.append(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    if sample_interval > 0:
        time.sleep(sample_interval)

    filter_lower = name_filter.lower() if name_filter else None
    results: list[ProcessInfo] = []
    for proc in procs_cache:
        try:
            with proc.oneshot():
                name = proc.name() or "<unknown>"
                if filter_lower and filter_lower not in name.lower():
                    continue
                cpu_pct = proc.cpu_percent(interval=None)
                mem_pct = proc.memory_percent()
                mem_info = proc.memory_info()
                try:
                    user = proc.username() or "-"
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    user = "-"
                results.append(
                    ProcessInfo(
                        pid=proc.pid,
                        name=name,
                        status=proc.status(),
                        username=user,
                        cpu_percent=round(float(cpu_pct), 1),
                        memory_percent=round(float(mem_pct), 2),
                        memory_rss_bytes=int(mem_info.rss),
                        num_threads=int(proc.num_threads()),
                    )
                )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    key_map = {
        "cpu": lambda p: (p.cpu_percent, p.memory_rss_bytes),
        "memory": lambda p: (p.memory_rss_bytes, p.cpu_percent),
        "pid": lambda p: -p.pid,
    }
    sort_fn = key_map.get(sort_by, key_map["memory"])
    results.sort(key=sort_fn, reverse=True)
    return results[: max(1, limit)]


def _lookup_process_name(pid: int | None, cache: dict[int, str]) -> str:
    """Resolve and cache a process name for a PID."""
    if pid is None:
        return "-"
    if pid not in cache:
        try:
            cache[pid] = psutil.Process(pid).name() or "<unknown>"
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            cache[pid] = "<unknown>"
    return cache[pid]


def collect_listening_ports(port_filter: int | None = None) -> list[ListeningPort]:
    """Collect active TCP/UDP listening sockets mapped to owning process names."""
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return []

    pid_names: dict[int, str] = {}
    ports: list[ListeningPort] = []
    seen: set[tuple[str, str, int, int | None]] = set()

    for conn in connections:
        if not conn.laddr:
            continue
        is_tcp = conn.type == socket.SOCK_STREAM
        is_udp = conn.type == socket.SOCK_DGRAM
        if is_tcp and conn.status != psutil.CONN_LISTEN:
            continue
        if is_udp and conn.raddr:
            continue
        if not (is_tcp or is_udp):
            continue

        proto = "TCP" if is_tcp else "UDP"
        addr = conn.laddr.ip
        port = int(conn.laddr.port)
        if port_filter is not None and port != port_filter:
            continue

        pid = conn.pid
        dedup_key = (proto, addr, port, pid)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        proc_name = _lookup_process_name(pid, pid_names)

        ports.append(
            ListeningPort(
                protocol=proto,
                local_addr=addr,
                port=port,
                pid=pid,
                process_name=proc_name,
                status=conn.status if is_tcp else "BOUND",
            )
        )

    ports.sort(key=lambda item: (item.port, item.protocol, item.local_addr))
    return ports


def collect_network_interfaces() -> list[NetworkInterfaceStats]:
    """Collect per-interface link status, IPv4 addresses, and I/O counters."""
    stats_map = psutil.net_if_stats()
    addrs_map = psutil.net_if_addrs()
    io_map = psutil.net_io_counters(pernic=True)

    interfaces: list[NetworkInterfaceStats] = []
    for name, st in stats_map.items():
        io = io_map.get(name)
        ipv4 = [
            addr.address
            for addr in addrs_map.get(name, [])
            if addr.family == socket.AF_INET
        ]
        interfaces.append(
            NetworkInterfaceStats(
                name=name,
                is_up=bool(st.isup),
                speed_mbps=int(st.speed or 0),
                bytes_sent=int(io.bytes_sent) if io else 0,
                bytes_recv=int(io.bytes_recv) if io else 0,
                packets_sent=int(io.packets_sent) if io else 0,
                packets_recv=int(io.packets_recv) if io else 0,
                errin=int(io.errin) if io else 0,
                errout=int(io.errout) if io else 0,
                ipv4_addresses=ipv4,
            )
        )

    interfaces.sort(key=lambda iface: (not iface.is_up, -(iface.bytes_recv + iface.bytes_sent), iface.name))
    return interfaces


def scan_disk_hogs(
    root: str | Path,
    top_n: int = 15,
    min_size_bytes: int = 1024 * 1024,
    mode: str = "files",
) -> list[LargeItem]:
    """Scan a directory tree safely (no symlink traversal) for largest files or subfolders.

    Args:
        root: Starting directory path.
        top_n: Maximum number of entries to return.
        min_size_bytes: Ignore entries smaller than this threshold.
        mode: 'files' for largest individual files, 'dirs' for immediate child folders.
    """
    root_path = Path(root).expanduser().resolve()
    if not root_path.exists() or not root_path.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {root_path}")

    items: list[LargeItem] = []

    def _dir_size(path: Path) -> int:
        total = 0
        stack = [path]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_file(follow_symlinks=False):
                                total += entry.stat(follow_symlinks=False).st_size
                            elif entry.is_dir(follow_symlinks=False):
                                stack.append(Path(entry.path))
                        except (PermissionError, OSError):
                            continue
            except (PermissionError, OSError):
                continue
        return total

    if mode == "dirs":
        try:
            with os.scandir(root_path) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            size = _dir_size(Path(entry.path))
                            if size >= min_size_bytes:
                                items.append(LargeItem(path=entry.path, size_bytes=size, is_dir=True))
                        elif entry.is_file(follow_symlinks=False):
                            size = entry.stat(follow_symlinks=False).st_size
                            if size >= min_size_bytes:
                                items.append(LargeItem(path=entry.path, size_bytes=size, is_dir=False))
                    except (PermissionError, OSError):
                        continue
        except (PermissionError, OSError):
            pass
    else:
        stack = [root_path]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_file(follow_symlinks=False):
                                size = entry.stat(follow_symlinks=False).st_size
                                if size >= min_size_bytes:
                                    items.append(LargeItem(path=entry.path, size_bytes=size, is_dir=False))
                            elif entry.is_dir(follow_symlinks=False):
                                stack.append(Path(entry.path))
                        except (PermissionError, OSError):
                            continue
            except (PermissionError, OSError):
                continue

    items.sort(key=lambda item: item.size_bytes, reverse=True)
    return items[: max(1, top_n)]


def collect_io_rates(interval: float = 0.5) -> IoSnapshot:
    """Sample disk and per-interface network I/O throughput over a time window."""
    sample_secs = max(0.1, float(interval))

    try:
        disk_before = psutil.disk_io_counters()
    except (RuntimeError, OSError):
        disk_before = None
    try:
        net_before = psutil.net_io_counters(pernic=True)
    except (RuntimeError, OSError):
        net_before = {}

    t0 = time.monotonic()
    time.sleep(sample_secs)
    elapsed = max(0.05, time.monotonic() - t0)

    try:
        disk_after = psutil.disk_io_counters()
    except (RuntimeError, OSError):
        disk_after = None
    try:
        net_after = psutil.net_io_counters(pernic=True)
    except (RuntimeError, OSError):
        net_after = {}

    disk_rate: DiskIoRate | None = None
    if disk_before is not None and disk_after is not None:
        disk_rate = DiskIoRate(
            read_bytes_per_sec=round(max(0, disk_after.read_bytes - disk_before.read_bytes) / elapsed, 1),
            write_bytes_per_sec=round(max(0, disk_after.write_bytes - disk_before.write_bytes) / elapsed, 1),
            read_count_per_sec=round(max(0, disk_after.read_count - disk_before.read_count) / elapsed, 1),
            write_count_per_sec=round(max(0, disk_after.write_count - disk_before.write_count) / elapsed, 1),
        )

    net_rates: list[NetIoRate] = []
    for name, after in net_after.items():
        before = net_before.get(name)
        if before is None:
            continue
        net_rates.append(
            NetIoRate(
                name=name,
                rx_bytes_per_sec=round(max(0, after.bytes_recv - before.bytes_recv) / elapsed, 1),
                tx_bytes_per_sec=round(max(0, after.bytes_sent - before.bytes_sent) / elapsed, 1),
                rx_packets_per_sec=round(max(0, after.packets_recv - before.packets_recv) / elapsed, 1),
                tx_packets_per_sec=round(max(0, after.packets_sent - before.packets_sent) / elapsed, 1),
            )
        )
    net_rates.sort(key=lambda r: -(r.rx_bytes_per_sec + r.tx_bytes_per_sec))

    return IoSnapshot(interval_seconds=round(elapsed, 2), disk=disk_rate, network=net_rates)


def _resolve_process(target: int | str) -> psutil.Process:
    """Resolve a PID or process name substring to a psutil.Process instance."""
    if isinstance(target, int) or (isinstance(target, str) and target.isdigit()):
        pid = int(target)
        try:
            return psutil.Process(pid)
        except psutil.NoSuchProcess as exc:
            raise LookupError(f"No process found with PID {pid}.") from exc

    query = str(target).strip().lower()
    if not query:
        raise LookupError("Process target cannot be empty.")

    matches: list[psutil.Process] = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name == query:
                return proc
            if query in name:
                matches.append(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    if not matches:
        raise LookupError(f"No running process matching '{target}'.")
    return matches[0]


def collect_process_detail(target: int | str, sample_interval: float = 0.1) -> ProcessDetail:
    """Collect detailed runtime metadata, resource footprint, and children for a process."""
    proc = _resolve_process(target)
    try:
        proc.cpu_percent(interval=None)
        if sample_interval > 0:
            time.sleep(sample_interval)

        with proc.oneshot():
            name = proc.name() or "<unknown>"
            status = proc.status()
            cpu_pct = round(float(proc.cpu_percent(interval=None)), 1)
            mem_pct = round(float(proc.memory_percent()), 2)
            mem_info = proc.memory_info()
            num_threads = int(proc.num_threads())
            create_ts = proc.create_time()
            ppid: int | None = proc.ppid()
    except (psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
        raise LookupError(f"Process '{target}' exited before inspection completed.") from exc
    except psutil.AccessDenied as exc:
        raise PermissionError(f"Access denied inspecting process '{target}'.") from exc

    def _safe(fn, default):
        try:
            return fn()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            return default

    parent_name = "-"
    if ppid:
        parent_name = _safe(lambda: psutil.Process(ppid).name(), "<unknown>")

    username = _safe(proc.username, "-") or "-"
    exe = _safe(proc.exe, "-") or "-"
    cmdline = _safe(proc.cmdline, []) or []
    cwd = _safe(proc.cwd, "-") or "-"
    open_files = _safe(lambda: len(proc.open_files()), None)
    connections = _safe(lambda: len(proc.net_connections(kind="inet")), None)

    children_summaries: list[ChildProcessSummary] = []
    for child in _safe(lambda: proc.children(recursive=False), []):
        try:
            children_summaries.append(
                ChildProcessSummary(
                    pid=child.pid,
                    name=child.name() or "<unknown>",
                    status=child.status(),
                )
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return ProcessDetail(
        pid=proc.pid,
        ppid=ppid,
        parent_name=parent_name,
        name=name,
        status=status,
        username=username,
        exe=exe,
        cmdline=cmdline,
        cwd=cwd,
        create_time_iso=_utc_iso(create_ts),
        cpu_percent=cpu_pct,
        memory_percent=mem_pct,
        memory_rss_bytes=int(mem_info.rss),
        memory_vms_bytes=int(mem_info.vms),
        num_threads=num_threads,
        open_files_count=open_files,
        connections_count=connections,
        children=children_summaries,
    )


def collect_system_report(
    top_n: int = 10,
    thresholds: HealthThresholds | None = None,
    cpu_interval: float = 0.2,
) -> SystemReport:
    """Collect a unified SystemReport with health diagnostics."""
    host = collect_host_info()
    cpu = collect_cpu_snapshot(interval=cpu_interval)
    memory = collect_memory_snapshot()
    battery = collect_battery_snapshot()
    disks = collect_disks()
    top_procs = collect_top_processes(limit=top_n, sort_by="memory", sample_interval=0.1)
    ports = collect_listening_ports()
    net = collect_network_interfaces()
    findings, overall = evaluate_health(
        cpu=cpu,
        memory=memory,
        disks=disks,
        processes=top_procs,
        thresholds=thresholds or HealthThresholds(),
        network_interfaces=net,
    )
    return SystemReport(
        generated_at_iso=_utc_iso(),
        host=host,
        cpu=cpu,
        memory=memory,
        battery=battery,
        disks=disks,
        top_processes=top_procs,
        listening_ports=ports,
        network_interfaces=net,
        findings=findings,
        overall_status=overall,
    )


def _filter_tree_node(node: ProcessTreeNode, query: str) -> ProcessTreeNode | None:
    """Prune tree branches that neither match `query` nor have matching descendants."""
    filtered_children = [
        child for c in node.children if (child := _filter_tree_node(c, query)) is not None
    ]
    matches = query in node.name.lower() or query == str(node.pid)
    if matches or filtered_children:
        return ProcessTreeNode(
            pid=node.pid,
            ppid=node.ppid,
            name=node.name,
            status=node.status,
            cpu_percent=node.cpu_percent,
            memory_rss_bytes=node.memory_rss_bytes,
            children=filtered_children,
        )
    return None


def collect_process_tree(
    root: int | str | None = None,
    name_filter: str | None = None,
    max_depth: int | None = None,
) -> list[ProcessTreeNode]:
    """Build a hierarchical parent-child tree of running OS processes."""
    root_pid: int | None = None
    if root is not None:
        root_pid = _resolve_process(root).pid

    nodes_raw: dict[int, dict[str, object]] = {}
    children_map: dict[int, list[int]] = {}

    for proc in psutil.process_iter(["pid", "ppid", "name", "status", "memory_info"]):
        try:
            info = proc.info
            pid = int(info["pid"])
            ppid_val = info.get("ppid")
            ppid = int(ppid_val) if ppid_val is not None else None
            mem_info = info.get("memory_info")
            rss = int(mem_info.rss) if mem_info is not None else 0
            nodes_raw[pid] = {
                "pid": pid,
                "ppid": ppid,
                "name": str(info.get("name") or "<unknown>"),
                "status": str(info.get("status") or "unknown"),
                "cpu_percent": round(float(proc.cpu_percent(interval=None)), 1),
                "memory_rss_bytes": rss,
            }
            if ppid is not None and ppid != pid:
                children_map.setdefault(ppid, []).append(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    if root_pid is not None:
        if root_pid not in nodes_raw:
            raise LookupError(f"Root process PID {root_pid} is no longer accessible.")
        root_pids = [root_pid]
    else:
        root_pids = [
            pid
            for pid, data in nodes_raw.items()
            if data["ppid"] is None or data["ppid"] == 0 or data["ppid"] not in nodes_raw
        ]

    depth_limit = max(1, max_depth) if max_depth is not None else None
    visited: set[int] = set()

    def _build(pid: int, depth: int) -> ProcessTreeNode | None:
        if pid in visited or pid not in nodes_raw:
            return None
        visited.add(pid)
        data = nodes_raw[pid]
        child_nodes: list[ProcessTreeNode] = []
        if depth_limit is None or depth < depth_limit:
            for cpid in children_map.get(pid, []):
                child_node = _build(cpid, depth + 1)
                if child_node is not None:
                    child_nodes.append(child_node)
            child_nodes.sort(key=lambda n: (-n.memory_rss_bytes, n.name.lower(), n.pid))

        return ProcessTreeNode(
            pid=int(data["pid"]),
            ppid=data["ppid"] if isinstance(data["ppid"], int) else None,
            name=str(data["name"]),
            status=str(data["status"]),
            cpu_percent=float(data["cpu_percent"]),
            memory_rss_bytes=int(data["memory_rss_bytes"]),
            children=child_nodes,
        )

    roots: list[ProcessTreeNode] = []
    for rpid in root_pids:
        node = _build(rpid, 1)
        if node is not None:
            roots.append(node)
    roots.sort(key=lambda n: (-n.memory_rss_bytes, n.name.lower(), n.pid))

    if name_filter:
        query = name_filter.strip().lower()
        if query:
            roots = [filtered for node in roots if (filtered := _filter_tree_node(node, query)) is not None]

    return roots


def collect_network_connections(
    state_filter: str | None = None,
    port_filter: int | None = None,
    process_filter: str | None = None,
    limit: int = 100,
) -> ConnectionReport:
    """Collect active TCP/UDP socket connections with per-state summary counts."""
    try:
        raw_conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return ConnectionReport(total_count=0, state_counts={}, connections=[])

    pid_names: dict[int, str] = {}
    state_q = state_filter.strip().upper() if state_filter else None
    proc_q = process_filter.strip().lower() if process_filter else None

    matched: list[NetworkConnectionInfo] = []
    state_counts: dict[str, int] = {}

    for conn in raw_conns:
        if not conn.laddr:
            continue
        is_tcp = conn.type == socket.SOCK_STREAM
        is_udp = conn.type == socket.SOCK_DGRAM
        if not (is_tcp or is_udp):
            continue

        proto = "TCP" if is_tcp else "UDP"
        local_addr = conn.laddr.ip
        local_port = int(conn.laddr.port)
        remote_addr = conn.raddr.ip if conn.raddr else "-"
        remote_port = int(conn.raddr.port) if conn.raddr else None
        status = str(conn.status) if is_tcp else ("CONNECTED" if conn.raddr else "BOUND")

        if state_q and status.upper() != state_q:
            continue
        if port_filter is not None and local_port != port_filter and remote_port != port_filter:
            continue

        proc_name = _lookup_process_name(conn.pid, pid_names)
        if proc_q and proc_q not in proc_name.lower():
            continue

        state_counts[status] = state_counts.get(status, 0) + 1
        matched.append(
            NetworkConnectionInfo(
                protocol=proto,
                local_addr=local_addr,
                local_port=local_port,
                remote_addr=remote_addr,
                remote_port=remote_port,
                status=status,
                pid=conn.pid,
                process_name=proc_name,
            )
        )

    priority = {"ESTABLISHED": 0, "SYN_SENT": 1, "SYN_RECV": 2, "CLOSE_WAIT": 3, "TIME_WAIT": 4, "LISTEN": 5}
    matched.sort(key=lambda c: (priority.get(c.status, 9), c.local_port, c.process_name.lower()))
    sorted_counts = dict(sorted(state_counts.items(), key=lambda kv: (-kv[1], kv[0])))

    return ConnectionReport(
        total_count=len(matched),
        state_counts=sorted_counts,
        connections=matched[: max(1, limit)],
    )


def _resolve_ips(host: str, port: int | None = None) -> list[str]:
    """Resolve unique IP addresses for a hostname."""
    infos = socket.getaddrinfo(host, port or 0, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in seen:
            seen.append(ip)
    return seen


def _parse_host_port(target: str) -> tuple[str, int | None]:
    """Parse 'host:port', '[ipv6]:port', or bare 'host' into (host, port)."""
    if target.startswith("["):
        end_bracket = target.find("]")
        if end_bracket != -1:
            host = target[1:end_bracket]
            rest = target[end_bracket + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, None
    if ":" in target and target.count(":") == 1:
        host, port_str = target.rsplit(":", 1)
        if host and port_str.isdigit():
            return host, int(port_str)
    return target, None


def probe_target(target: str, timeout: float = 3.0) -> ProbeResult:
    """Probe a DNS hostname, TCP host:port endpoint, or HTTP(S) URL for reachability and latency."""
    cleaned = target.strip()
    timeout_s = max(0.2, float(timeout))
    t0 = time.perf_counter()

    if cleaned.lower().startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(cleaned)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        resolved: list[str] = []
        try:
            if host:
                resolved = _resolve_ips(host, port)
        except OSError:
            resolved = []

        def _do_http(method: str) -> tuple[bool, int | None, str | None]:
            req = urllib.request.Request(cleaned, method=method, headers={"User-Agent": "SysPulse-Probe/1.2"})
            try:
                with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                    code = int(resp.getcode())
                    return (200 <= code < 400), code, None
            except urllib.error.HTTPError as exc:
                if exc.code == 405 and method == "HEAD":
                    return _do_http("GET")
                return False, int(exc.code), f"HTTP {exc.code}: {exc.reason}"
            except (urllib.error.URLError, OSError) as exc:
                reason = getattr(exc, "reason", exc)
                return False, None, str(reason)

        ok, status_code, err = _do_http("HEAD")
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return ProbeResult(
            target=cleaned,
            kind="http",
            host=host,
            port=port,
            ok=ok,
            latency_ms=latency_ms,
            status_code=status_code,
            resolved_ips=resolved,
            error=err,
        )

    host, port = _parse_host_port(cleaned)
    if port is not None:
        resolved = []
        try:
            resolved = _resolve_ips(host, port)
            with socket.create_connection((host, port), timeout=timeout_s):
                pass
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return ProbeResult(
                target=cleaned,
                kind="tcp",
                host=host,
                port=port,
                ok=True,
                latency_ms=latency_ms,
                resolved_ips=resolved,
            )
        except OSError as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return ProbeResult(
                target=cleaned,
                kind="tcp",
                host=host,
                port=port,
                ok=False,
                latency_ms=latency_ms,
                resolved_ips=resolved,
                error=str(exc),
            )

    try:
        resolved = _resolve_ips(host)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return ProbeResult(
            target=cleaned,
            kind="dns",
            host=host,
            port=None,
            ok=bool(resolved),
            latency_ms=latency_ms,
            resolved_ips=resolved,
            error=None if resolved else "No addresses returned",
        )
    except OSError as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return ProbeResult(
            target=cleaned,
            kind="dns",
            host=host,
            port=None,
            ok=False,
            latency_ms=latency_ms,
            error=str(exc),
        )


def probe_targets(targets: Sequence[str], timeout: float = 3.0) -> list[ProbeResult]:
    """Probe multiple DNS, TCP, or HTTP(S) targets sequentially."""
    return [probe_target(target, timeout=timeout) for target in targets]


_SENSITIVE_ENV_TOKENS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH",
    "COOKIE",
    "SESSION",
)


def collect_env_audit(name_filter: str | None = None) -> EnvAudit:
    """Audit PATH integrity (missing/duplicate directories) and collect redacted env variables."""
    raw_path = os.environ.get("PATH", "")
    seen_norm: dict[str, int] = {}
    path_entries: list[PathEntryStatus] = []
    missing_count = 0
    duplicate_count = 0

    for idx, entry in enumerate((p for p in raw_path.split(os.pathsep) if p), start=1):
        norm = os.path.normcase(os.path.normpath(entry))
        dup_of = seen_norm.get(norm)
        if dup_of is None:
            seen_norm[norm] = idx
        else:
            duplicate_count += 1

        p_obj = Path(entry)
        exists = p_obj.exists()
        is_dir = p_obj.is_dir() if exists else False
        if not exists or not is_dir:
            missing_count += 1

        path_entries.append(
            PathEntryStatus(
                index=idx,
                path=entry,
                exists=exists,
                is_dir=is_dir,
                duplicate_of=dup_of,
            )
        )

    filter_q = name_filter.strip().lower() if name_filter else None
    variables: dict[str, str] = {}
    redacted_count = 0
    for key in sorted(os.environ):
        if filter_q and filter_q not in key.lower():
            continue
        upper_key = key.upper()
        if any(tok in upper_key for tok in _SENSITIVE_ENV_TOKENS):
            variables[key] = "***REDACTED***"
            redacted_count += 1
        else:
            variables[key] = os.environ[key]

    venv = os.environ.get("VIRTUAL_ENV") or os.environ.get("CONDA_PREFIX") or None
    return EnvAudit(
        python_executable=sys.executable,
        virtual_env=venv,
        cwd=os.getcwd(),
        path_entries=path_entries,
        missing_path_count=missing_count,
        duplicate_path_count=duplicate_count,
        variables=variables,
        redacted_count=redacted_count,
    )
