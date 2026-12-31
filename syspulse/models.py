"""Typed data models for SysPulse snapshots and diagnostics."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class HostInfo:
    """Basic host and operating system metadata."""

    hostname: str
    os_name: str
    os_release: str
    machine: str
    python_version: str
    boot_time_iso: str
    uptime_seconds: float


@dataclass(frozen=True)
class CpuSnapshot:
    """CPU utilization and frequency snapshot."""

    physical_cores: int
    logical_cores: int
    total_percent: float
    per_core_percent: list[float]
    freq_mhz: float | None = None
    load_avg: tuple[float, float, float] | None = None


@dataclass(frozen=True)
class MemorySnapshot:
    """RAM and swap utilization snapshot."""

    total_bytes: int
    available_bytes: int
    used_bytes: int
    percent: float
    swap_total_bytes: int
    swap_used_bytes: int
    swap_percent: float


@dataclass(frozen=True)
class BatterySnapshot:
    """Battery charge and power status."""

    percent: float
    power_plugged: bool
    secs_left: int | None


@dataclass(frozen=True)
class DiskPartition:
    """Mounted disk partition usage metrics."""

    device: str
    mountpoint: str
    fstype: str
    total_bytes: int
    used_bytes: int
    free_bytes: int
    percent: float


@dataclass(frozen=True)
class LargeItem:
    """Large file or directory entry discovered during disk hog scan."""

    path: str
    size_bytes: int
    is_dir: bool


@dataclass(frozen=True)
class ProcessInfo:
    """Snapshot of a running OS process."""

    pid: int
    name: str
    status: str
    username: str
    cpu_percent: float
    memory_percent: float
    memory_rss_bytes: int
    num_threads: int


@dataclass(frozen=True)
class ListeningPort:
    """Active TCP/UDP listening socket mapped to its owning process."""

    protocol: str
    local_addr: str
    port: int
    pid: int | None
    process_name: str
    status: str


@dataclass(frozen=True)
class NetworkInterfaceStats:
    """Network interface link state, addresses, and I/O counters."""

    name: str
    is_up: bool
    speed_mbps: int
    bytes_sent: int
    bytes_recv: int
    packets_sent: int
    packets_recv: int
    errin: int
    errout: int
    ipv4_addresses: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class HealthThresholds:
    """Configurable thresholds for system health diagnostics."""

    cpu_warn: float = 80.0
    cpu_crit: float = 95.0
    mem_warn: float = 80.0
    mem_crit: float = 95.0
    swap_warn: float = 70.0
    disk_warn: float = 85.0
    disk_crit: float = 95.0
    proc_mem_warn_mb: float = 1500.0
    net_err_warn: int = 50


@dataclass(frozen=True)
class DiskIoRate:
    """Measured disk I/O throughput over a sampling window."""

    read_bytes_per_sec: float
    write_bytes_per_sec: float
    read_count_per_sec: float
    write_count_per_sec: float


@dataclass(frozen=True)
class NetIoRate:
    """Measured per-interface network throughput over a sampling window."""

    name: str
    rx_bytes_per_sec: float
    tx_bytes_per_sec: float
    rx_packets_per_sec: float
    tx_packets_per_sec: float


@dataclass(frozen=True)
class IoSnapshot:
    """Combined disk and network throughput rates."""

    interval_seconds: float
    disk: DiskIoRate | None
    network: list[NetIoRate]


@dataclass(frozen=True)
class ChildProcessSummary:
    """Lightweight summary of a child process."""

    pid: int
    name: str
    status: str


@dataclass(frozen=True)
class ProcessDetail:
    """Deep inspection snapshot for a single process."""

    pid: int
    ppid: int | None
    parent_name: str
    name: str
    status: str
    username: str
    exe: str
    cmdline: list[str]
    cwd: str
    create_time_iso: str
    cpu_percent: float
    memory_percent: float
    memory_rss_bytes: int
    memory_vms_bytes: int
    num_threads: int
    open_files_count: int | None
    connections_count: int | None
    children: list[ChildProcessSummary] = field(default_factory=list)


@dataclass(frozen=True)
class DiskDelta:
    """Disk usage change between two diagnostic reports."""

    mountpoint: str
    used_delta_bytes: int
    free_delta_bytes: int
    percent_delta: float


@dataclass(frozen=True)
class ProcessDelta:
    """Memory and CPU change for a process present in both snapshots."""

    pid: int
    name: str
    rss_delta_bytes: int
    cpu_delta: float


@dataclass(frozen=True)
class NetDelta:
    """Network traffic and error change per interface."""

    name: str
    rx_delta_bytes: int
    tx_delta_bytes: int
    err_delta: int


@dataclass(frozen=True)
class ReportDiff:
    """Structured comparison between two SysPulse JSON reports."""

    before_iso: str
    after_iso: str
    hostname: str
    cpu_delta_percent: float
    mem_delta_percent: float
    mem_used_delta_bytes: int
    swap_delta_percent: float
    disk_deltas: list[DiskDelta]
    opened_ports: list[dict[str, Any]]
    closed_ports: list[dict[str, Any]]
    process_deltas: list[ProcessDelta]
    new_processes: list[dict[str, Any]]
    exited_processes: list[dict[str, Any]]
    network_deltas: list[NetDelta]


@dataclass(frozen=True)
class HealthFinding:
    """Single diagnostic check finding."""

    severity: str  # "ok" | "warning" | "critical"
    category: str
    message: str
    recommendation: str = ""


@dataclass(frozen=True)
class ProcessTreeNode:
    """Hierarchical process node for tree visualization."""

    pid: int
    ppid: int | None
    name: str
    status: str
    cpu_percent: float
    memory_rss_bytes: int
    children: list[ProcessTreeNode] = field(default_factory=list)


@dataclass(frozen=True)
class NetworkConnectionInfo:
    """Active TCP/UDP socket connection mapped to its owning process."""

    protocol: str
    local_addr: str
    local_port: int
    remote_addr: str
    remote_port: int | None
    status: str
    pid: int | None
    process_name: str


@dataclass(frozen=True)
class ConnectionReport:
    """Filtered active network connections and per-state summary counts."""

    total_count: int
    state_counts: dict[str, int]
    connections: list[NetworkConnectionInfo]


@dataclass(frozen=True)
class ProbeResult:
    """Result of a DNS, TCP port, or HTTP(S) connectivity probe."""

    target: str
    kind: str  # "dns" | "tcp" | "http"
    host: str
    port: int | None
    ok: bool
    latency_ms: float
    status_code: int | None = None
    resolved_ips: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass(frozen=True)
class PathEntryStatus:
    """Integrity status for a single PATH directory entry."""

    index: int
    path: str
    exists: bool
    is_dir: bool
    duplicate_of: int | None = None


@dataclass(frozen=True)
class EnvAudit:
    """Runtime environment, PATH integrity, and redacted variable audit."""

    python_executable: str
    virtual_env: str | None
    cwd: str
    path_entries: list[PathEntryStatus]
    missing_path_count: int
    duplicate_path_count: int
    variables: dict[str, str]
    redacted_count: int


@dataclass(frozen=True)
class SystemReport:
    """Complete system health and diagnostics report."""

    generated_at_iso: str
    host: HostInfo
    cpu: CpuSnapshot
    memory: MemorySnapshot
    battery: BatterySnapshot | None
    disks: list[DiskPartition]
    top_processes: list[ProcessInfo]
    listening_ports: list[ListeningPort]
    network_interfaces: list[NetworkInterfaceStats]
    findings: list[HealthFinding]
    overall_status: str  # "ok" | "warning" | "critical"

    def to_dict(self) -> dict[str, Any]:
        """Convert the entire report tree into JSON-serializable primitives."""
        return asdict(self)
