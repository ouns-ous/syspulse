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


@dataclass(frozen=True)
class HealthFinding:
    """Single diagnostic check finding."""

    severity: str  # "ok" | "warning" | "critical"
    category: str
    message: str
    recommendation: str = ""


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
