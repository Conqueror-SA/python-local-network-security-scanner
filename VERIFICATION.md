# Build verification

Execution environment: Linux, CPython 3.12.16.

- `python -m unittest discover -s tests -v`: 15 tests passed, using
  synthetic records and mocked Windows subprocess results.
- `python audit.py --help`: CLI usage displayed successfully.
- ZIP integrity and file-list checks; test suite and CLI help rerun from an
  extracted copy during verification.

Not verified: actual Windows PowerShell execution, Get-NetTCPConnection on
a Windows machine, Windows permissions, visibility, and report generation
from a real Windows TCP table. No live collection, remote connections,
port probing, network scanning or dependency downloads were performed.
