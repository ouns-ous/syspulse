# SysPulse

**SysPulse** is a cross-platform **System Utilities** CLI and live terminal monitor for inspecting host health, CPU & memory pressure, top processes, active listening TCP/UDP ports, mounted disk usage, large directory/file hogs, and network interface I/O. It also includes a threshold-driven health doctor and JSON/Markdown diagnostic report exporter.

---

## Features

- **System Overview (`status`)**: Host metadata, uptime, per-core/aggregate CPU usage, RAM & swap utilization, battery state, mounted disks, and health findings.
- **Process Explorer (`top`)**: Rank running processes by `memory`, `cpu`, or `pid`, with optional substring filtering (`--filter`) and JSON output.
- **Listening Port Inspector (`ports`)**: Map active TCP/UDP listening sockets to owning PIDs and process names (with `--port` filtering).
- **Disk & Hog Scanner (`disk`, `hogs`)**: View mounted partitions or safely scan any directory tree (without following symlinks) to pinpoint the largest files or subdirectories.
- **Network Diagnostics (`net`)**: Inspect link state, IPv4 addresses, link speed, RX/TX byte counters, and packet errors per interface.
- **Health Doctor (`doctor`)**: Evaluate CPU, RAM, swap, disk, zombie process, and per-process RSS thresholds; returns CI/automation-friendly exit codes (`0` = OK, `1` = Warning, `2` = Critical).
- **Live Terminal Dashboard (`watch`)**: Auto-refreshing multi-pane Rich terminal UI.
- **Report Export (`report`)**: Export complete system snapshots as formatted **JSON** or **Markdown**.

---

## Installation

```bash
git clone https://github.com/ouns-ous/syspulse.git
cd syspulse
pip install -r requirements.txt
```

Optionally install in editable mode to expose the `syspulse` command globally:

```bash
pip install -e .
```

---

## Quick Usage

```bash
# Default system overview
python main.py status

# Top 10 processes by CPU matching "python"
python main.py top --sort cpu --limit 10 --filter python

# Active listening ports (or inspect a specific port)
python main.py ports
python main.py ports --port 8080

# Mounted disk partitions & largest files/folders
python main.py disk
python main.py hogs C:\Users\HP\projects --mode dirs --top 10 --min-mb 5

# Network interface counters
python main.py net

# Threshold health check
python main.py doctor --cpu-warn 75 --mem-warn 80 --disk-warn 85

# Live auto-refreshing dashboard
python main.py watch --interval 1.5

# Export a Markdown or JSON diagnostic report
python main.py report --format markdown -o diagnostic-report.md
python main.py report --format json -o diagnostic-report.json
```

All inspection subcommands (`status`, `top`, `ports`, `disk`, `hogs`, `net`, `doctor`) also support `--json` for scripting and automation.

---

## Project Structure

```text
syspulse/
├── main.py
├── pyproject.toml
├── requirements.txt
├── LICENSE
├── README.md
├── syspulse/
│   ├── __init__.py
│   ├── models.py       # Typed dataclasses for snapshots, findings, and reports
│   ├── collectors.py   # psutil + stdlib collectors and safe disk hog scanner
│   ├── analyzer.py     # Configurable threshold rules & health evaluation engine
│   ├── reporter.py     # Rich tables, live dashboard layout, JSON & Markdown export
│   └── cli.py          # Argparse CLI subcommands and exit-code handling
└── tests/
    ├── test_analyzer.py
    ├── test_collectors.py
    ├── test_reporter.py
    └── test_cli.py
```

---

## Running Tests

```bash
pytest -v
```

---

## License

MIT License — see [LICENSE](LICENSE) for details.
