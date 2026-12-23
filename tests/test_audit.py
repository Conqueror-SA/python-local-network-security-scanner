import contextlib
import datetime as dt
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import audit


def row(address, port, pid=123):
    return {"LocalAddress": address, "LocalPort": port, "OwningProcess": pid}


class ListenerTests(unittest.TestCase):
    def test_ipv4_wildcard_review(self):
        self.assertEqual(audit.Listener("0.0.0.0", 80, 1).as_record()["review_flag"],
                         "WILDCARD_BIND")

    def test_ipv6_wildcard_review(self):
        item = audit.Listener("0:0:0:0:0:0:0:0", 443, 1)
        self.assertEqual(item.address, "::")
        self.assertTrue(item.wildcard)

    def test_loopback_both_families(self):
        for address in ("127.0.0.1", "127.0.0.2", "::1"):
            with self.subTest(address=address):
                record = audit.Listener(address, 5000, 2).as_record()
                self.assertEqual(record["binding"], "loopback")
                self.assertIsNone(record["review_flag"])

    def test_specific_addresses_not_flagged(self):
        for address in ("192.0.2.10", "2001:db8::10", "fe80::1%12"):
            with self.subTest(address=address):
                self.assertEqual(audit.Listener(address, 80, None).as_record()["binding"],
                                 "specific_address")

    def test_invalid_listener_fields(self):
        for fields in (("example.invalid", 80, 1), ("::", 0, 1), ("::", 65536, 1),
                       ("::", True, 1), ("::", 80, -1), ("::", 80, True)):
            with self.subTest(fields=fields), self.assertRaises(audit.AuditError):
                audit.Listener(*fields)


class JsonAndReportTests(unittest.TestCase):
    def test_empty_snapshot(self):
        records = audit.parse_os_json("[]")
        report = audit.build_report(records, source="synthetic")
        self.assertEqual(report["summary"], {
            "listening_tcp_sockets": 0, "wildcard_bind_review_flags": 0})

    def test_mixed_snapshot_summary_and_order(self):
        rows = [row("::", 9000), row("127.0.0.1", 80), row("0.0.0.0", 8080)]
        records = audit.parse_os_json(json.dumps(rows))
        report = audit.build_report(records, source="synthetic",
            timestamp=dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc))
        self.assertEqual(report["summary"]["wildcard_bind_review_flags"], 2)
        self.assertEqual(report["summary"]["listening_tcp_sockets"], 3)
        self.assertEqual([r["local_address"] for r in report["listeners"]],
                         ["0.0.0.0", "127.0.0.1", "::"])
        self.assertIn("not proof", report["notice"])
        self.assertEqual(report["generated_at_utc"], "2025-01-01T00:00:00+00:00")

    def test_rejects_malformed_data(self):
        for payload in ("", "{", "null", "{}", "[1]", "[{}]",
                        json.dumps([row("bad", 80)])):
            with self.subTest(payload=payload), self.assertRaises(audit.AuditError):
                audit.parse_os_json(payload)


class CollectionTests(unittest.TestCase):
    @patch("audit.sys.platform", "win32")
    @patch.dict("audit.os.environ", {"SystemRoot": "C:/Windows"})
    @patch("audit.subprocess.run")
    def test_mocked_success(self, run):
        run.return_value = subprocess.CompletedProcess([], 0,
            stdout=json.dumps([row("0.0.0.0", 443)]), stderr="")
        self.assertEqual(audit.collect_windows_listeners()[0].port, 443)
        args, kwargs = run.call_args
        self.assertIn("Get-NetTCPConnection", args[0][-1])
        self.assertIn("-NoProfile", args[0])
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["timeout"], 30)

    @patch("audit.sys.platform", "win32")
    @patch.dict("audit.os.environ", {"SystemRoot": "C:/Windows"})
    @patch("audit.subprocess.run")
    def test_nonzero_exit_fails(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, stdout="[]", stderr="denied")
        with self.assertRaisesRegex(audit.AuditError, "query failed"):
            audit.collect_windows_listeners()

    @patch("audit.sys.platform", "win32")
    @patch.dict("audit.os.environ", {"SystemRoot": "C:/Windows"})
    @patch("audit.subprocess.run")
    def test_timeout_fails(self, run):
        run.side_effect = subprocess.TimeoutExpired("powershell", 30)
        with self.assertRaises(audit.AuditError):
            audit.collect_windows_listeners()

    @patch("audit.sys.platform", "linux")
    @patch("audit.subprocess.run")
    def test_unsupported_platform_does_not_execute(self, run):
        with self.assertRaisesRegex(audit.AuditError, "only on Windows"):
            audit.collect_windows_listeners()
        run.assert_not_called()


class CliTests(unittest.TestCase):
    @patch("audit.collect_windows_listeners")
    def test_cli_creates_json(self, collect):
        collect.return_value = [audit.Listener("::", 80, 1)]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(audit.main(["--output", str(path)]), 0)
            report = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(report["scope"], "local_machine_only")
            self.assertEqual(report["summary"]["wildcard_bind_review_flags"], 1)

    @patch("audit.collect_windows_listeners")
    def test_cli_failure_creates_no_report(self, collect):
        collect.side_effect = audit.AuditError("denied")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(audit.main(["--output", str(path)]), 1)
            self.assertFalse(path.exists())

    def test_output_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text("existing", encoding="utf-8")
            with self.assertRaises(audit.AuditError):
                audit.write_report({}, path)
            self.assertEqual(path.read_text(encoding="utf-8"), "existing")


if __name__ == "__main__":
    unittest.main()
