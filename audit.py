"""Defensive local listener inventory. No sockets are opened by this program."""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
from dataclasses import dataclass
from typing import Iterable


class AuditError(Exception):
    """A local collection or data validation failure."""


# Static script: no host parameters, CIM sessions, remote commands or network probes.
PS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$rows = @(Get-NetTCPConnection | Where-Object { $_.State -eq 'Listen' } |
    Select-Object LocalAddress, LocalPort, OwningProcess)
ConvertTo-Json -InputObject $rows -Compress -Depth 3
""".strip()

NOTICE = (
    "A wildcard bind is a review flag, not proof of a vulnerability or actual "
    "remote reachability. Firewall rules, routing, interface configuration and "
    "service policy can affect exposure."
)


@dataclass(frozen=True)
class Listener:
    address: str
    port: int
    pid: int | None

    def __post_init__(self):
        if not isinstance(self.address, str):
            raise AuditError("Invalid local address.")
        try:
            normalized = str(ipaddress.ip_address(self.address))
        except ValueError as exc:
            raise AuditError("Invalid local IP address in OS data.") from exc
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise AuditError("Invalid local TCP port.")
        if self.pid is not None and (type(self.pid) is not int or self.pid < 0):
            raise AuditError("Invalid owning process ID.")
        object.__setattr__(self, "address", normalized)

    @property
    def ip(self):
        return ipaddress.ip_address(self.address)

    @property
    def wildcard(self) -> bool:
        return self.ip.is_unspecified

    def as_record(self) -> dict:
        if self.wildcard:
            binding = "wildcard"
        elif self.ip.is_loopback:
            binding = "loopback"
        else:
            binding = "specific_address"
        return {
            "protocol": "TCP",
            "state": "LISTEN",
            "ip_version": self.ip.version,
            "local_address": self.address,
            "local_port": self.port,
            "owning_pid": self.pid,
            "binding": binding,
            "review_flag": "WILDCARD_BIND" if self.wildcard else None,
        }


def parse_os_json(payload: str) -> list[Listener]:
    """Parse only the static collector's output; no assumptions about reachability."""
    try:
        rows = json.loads(payload)
    except (ValueError, TypeError) as exc:
        raise AuditError("Local collector returned invalid JSON.") from exc
    if not isinstance(rows, list):
        raise AuditError("Expected a JSON array of local listener records.")
    listeners = []
    for index, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            raise AuditError(f"Invalid listener record {index}.")
        try:
            listeners.append(Listener(row["LocalAddress"], row["LocalPort"],
                                      row["OwningProcess"]))
        except KeyError as exc:
            raise AuditError(f"Missing field in listener record {index}.") from exc
        except AuditError as exc:
            raise AuditError(f"Record {index}: {exc}") from exc
    return listeners


def collect_windows_listeners() -> list[Listener]:
    """Read the local Windows TCP table through built-in Windows PowerShell."""
    if sys.platform != "win32":
        raise AuditError("Live collection is supported only on Windows.")
    system_root = os.environ.get("SystemRoot")
    if not system_root:
        raise AuditError("SystemRoot is unavailable.")
    powershell = Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    try:
        result = subprocess.run(
            [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive",
             "-Command", PS_SCRIPT],
            shell=False, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AuditError("Could not read the Windows TCP table: " + str(exc)) from exc
    if result.returncode != 0:
        detail = result.stderr.strip()
        raise AuditError(
            "Windows TCP table query failed. Check that Get-NetTCPConnection is "
            "available and that you have permission to read it."
            + (f" Details: {detail}" if detail else "")
        )
    return parse_os_json(result.stdout.lstrip("\ufeff"))


def build_report(listeners: Iterable[Listener], *, source: str,
                 timestamp: dt.datetime | None = None) -> dict:
    """Make a stable, JSON-serializable inventory from a snapshot."""
    now = timestamp or dt.datetime.now(dt.timezone.utc)
    records = sorted(
        listeners,
        key=lambda item: (item.ip.version, int(item.ip), item.address,
                          item.port, -1 if item.pid is None else item.pid),
    )
    return {
        "schema_version": 1,
        "scope": "local_machine_only",
        "data_source": source,
        "generated_at_utc": now.astimezone(dt.timezone.utc).isoformat(),
        "notice": NOTICE,
        "summary": {
            "listening_tcp_sockets": len(records),
            "wildcard_bind_review_flags": sum(item.wildcard for item in records),
        },
        "listeners": [item.as_record() for item in records],
    }


def write_report(report: dict, path: Path) -> None:
    """Create a new report; do not silently overwrite an existing file."""
    # Reject common UNC paths; use a local directory, not a mapped network drive.
    if str(path).startswith(("\\\\", "//")):
        raise AuditError("Use a local report path, not a UNC path.")
    try:
        with path.open("x", encoding="utf-8", newline="\n") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
    except OSError as exc:
        raise AuditError("Unable to create report: " + str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inventory local Windows listening TCP sockets without network probes.",
        epilog=NOTICE,
        allow_abbrev=False,
    )
    parser.add_argument("--output", type=Path, default=Path("local-audit.json"),
                        help="New local JSON report path (default: local-audit.json)")
    args = parser.parse_args(argv)
    try:
        report = build_report(collect_windows_listeners(),
                              source="Windows Get-NetTCPConnection (local)")
        write_report(report, args.output)
    except AuditError as exc:
        print(f"Audit failed: {exc}", file=sys.stderr)
        return 1
    summary = report["summary"]
    print(f"Listening TCP sockets: {summary['listening_tcp_sockets']}")
    print(f"Wildcard-bound review flags: {summary['wildcard_bind_review_flags']}")
    print(NOTICE)
    print(f"JSON report created: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
