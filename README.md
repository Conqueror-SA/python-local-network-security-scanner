# Python-Based Network Security Scanner

**Educational portfolio project — defensive local-machine audit only.**

This tool inventories listening TCP endpoints using the Windows operating
system's own TCP table and flags wildcard-bound listeners for manual review.
Despite its portfolio title, it is a passive inventory tool: it never opens a
network socket, connects to a host, sends packets, resolves hostnames, probes
ports or scans a remote network. There is no target or host argument.

## Prerequisites (Windows)

- Windows 10 or Windows 11 with the built-in Windows PowerShell 5.1 and
  the NetTCPIP module (Get-NetTCPConnection).
- Python 3.10 or later, preferably native 64-bit Python on 64-bit Windows.
- PowerShell or Command Prompt.
- No third-party Python packages. There is no pip install step and nothing
  is downloaded automatically.

## Quick start

1. Extract the ZIP into a writable local folder. Avoid shared, UNC or mapped
   network locations.
2. Open PowerShell in the extracted `network_security_scanner` directory.
3. Check Python and the Windows cmdlet are available:

   ```powershell
   py -3 --version
   Get-Command Get-NetTCPConnection
   ```

4. View available options, then create the report:

   ```powershell
   py -3 audit.py --help
   py -3 audit.py --output local-audit.json
   Get-Content .\local-audit.json
   ```

   If the Python launcher is unavailable, use `python` instead of `py -3`.
   The output argument is optional; the default is `local-audit.json`.
   Use a new filename on each run (the program will not overwrite files).
   The parent directory must already exist. Use a local, writable path.

## What the report means

The report includes UTC generation time, source, scope, summary counts,
TCP state, IP version, local address, port, owning PID, binding classification
and a nullable review flag. It contains no remote endpoint information.
An empty snapshot is valid if Windows returned no listening endpoints; a
collection failure instead produces a nonzero exit status and no report.

| Local bind | Classification | Review flag |
| --- | --- | --- |
| 0.0.0.0 | IPv4 wildcard | WILDCARD_BIND |
| :: | IPv6 wildcard | WILDCARD_BIND |
| 127.0.0.1 / ::1 | Loopback | None |
| Other specific IP address | Specific address | None |

A wildcard bind generally accepts connections on available interfaces for the
address family. **A flag is not proof of a vulnerability, an insecure service,
or external reachability.** A non-flagged listener is not certified safe
either. Review whether the listening service is expected and whether its
binding and firewall policy match the intended configuration. Do not change
system settings merely because a flag exists.

## Permissions and privacy

Start from a normal user account. Depending on Windows policy and permissions,
the TCP table query may fail or have restricted visibility. Only if authorized
and necessary, retry as administrator for local visibility. The tool never
requests elevation itself, changes firewall rules, stops services or modifies
network settings. Errors are displayed rather than silently treated as an
empty inventory. The report reveals local IPs, ports and process IDs; keep it
private and inspect or redact it before sharing.

## Architecture

- `audit.py` — fixed local PowerShell collector, JSON parser, validated
  listener model, address classification, report builder and CLI.
- `tests/test_audit.py` — standard-library unittest suite using synthetic
  records, mocked subprocess results and temporary report files.
- `requirements.txt` — no external dependencies.

The collector runs Windows PowerShell with no profile, no shell interpolation,
a fixed script, and a 30-second timeout. The script queries the local TCP
table with Get-NetTCPConnection, selects only listening records and emits JSON.
The parser validates each record before report creation.

## Automated tests

Run from the project root; no network or live collection is needed:

```powershell
py -3 -m unittest discover -s tests -v
```

## Limitations

- Windows-only live collector; mocked tests also run on other OSes.
- TCP listeners only. UDP, established connections, application versions,
  credentials, CVEs, firewall rules and remote reachability are not assessed.
- Snapshot, not continuous monitoring: endpoints and PIDs may change or be
  reused between collection and interpretation.
- IPv6 wildcard does not establish whether a socket accepts IPv4 connections;
  IPv4-mapped IPv6 behavior and per-interface reachability are not evaluated.
- Does not map process IDs to executables or assign vulnerability/severity scores.
- A report does not establish complete visibility; OS permissions and
  system policy may limit the returned records.
- No automatic remediation, packet capture, scanning, external services or
  telemetry.

## Portfolio description

Built a dependency-free Python CLI that inventories local Windows listening
TCP sockets, validates and classifies bind addresses, creates timestamped JSON
reports, and exercises parsing, classification, collection errors and CLI
behavior with automated synthetic/mocked tests. Designed for manual defensive
review rather than vulnerability detection.

## Example output and verification

`example-report.json` contains fictional addresses/ports/PIDs and is a
demonstration of the report schema, not evidence collected on a real system.
See `VERIFICATION.md` for the checks run during packaging.
