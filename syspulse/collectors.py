"""Cross-platform system metric collectors powered by psutil and stdlib."""

from __future__ import annotations

import os
import platform
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

import psutil

from .analyzer import evaluate_health
from .models import (
    BatterySnapshot,
    ChildProcessSummary,
    CpuSnapshot,
    DiskIoRate,
    DiskPartition,
    HealthThresholds,
    HostInfo,
    IoSnapshot,
    LargeItem,
    ListeningPort,
    MemorySnapshot,
    NetIoRate,
    NetworkInterfaceStats,
    ProcessDetail,
    ProcessInfo,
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

        proc_name = "-"
        if pid is not None:
            if pid not in pid_names:
                try:
                    pid_names[pid] = psutil.Process(pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    pid_names[pid] = "<unknown>"
            proc_name = pid_names[pid]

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
