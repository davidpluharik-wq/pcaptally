from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from pcaptally import cli
from tests import support


class Base(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "capture.pcap"

    def write(self, frames, linktype: int = 1):
        self.path.write_bytes(support.pcap_file(frames, linktype=linktype))
        return str(self.path)

    def run_cli(self, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(arguments))
        return code, out.getvalue(), err.getvalue()


class SummarizeTests(Base):
    def test_default_command_reads_a_bare_capture_path(self):
        path = self.write(support.handshake())
        code, out, _ = self.run_cli(path, "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("capture summary", out)
        self.assertIn("3 frames", out)

    def test_summary_contains_the_expected_counts(self):
        frames = support.handshake() + support.dns_exchange(1, "ok.example", start=1.0)
        path = self.write(frames)
        code, out, _ = self.run_cli("summarize", path, "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("5 frames", out)
        self.assertIn("tcp", out)
        self.assertIn("queries                1", out)
        self.assertIn("198.51.100.20", out)

    def test_json_is_valid_and_matches_the_text(self):
        path = self.write(support.handshake() + support.dns_exchange(7, "x.example", start=1.0))
        code, out, _ = self.run_cli("summarize", path, "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["tool"], "pcaptally")
        self.assertEqual(payload["totals"]["frames"], 5)
        self.assertEqual(payload["tcp"]["connections"], 1)
        self.assertEqual(payload["dns"]["queries"], 1)
        self.assertEqual(payload["capture"]["format"], "pcap")
        self.assertEqual(payload["conversations"][0]["protocol"], "tcp")

    def test_top_limits_conversations_and_hosts(self):
        frames = []
        for index in range(5):
            frames += support.handshake(sport=40000 + index, dport=1000 + index)
        path = self.write(frames)
        code, out, _ = self.run_cli("summarize", path, "--top", "2", "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("... 3 more", out)
        payload = json.loads(self.run_cli("summarize", path, "--json", "--top", "2")[1])
        self.assertEqual(len(payload["conversations"]), 2)
        self.assertEqual(len(payload["ip_conversations"]), 1)

    def test_top_zero_prints_every_conversation(self):
        frames = support.handshake(sport=40000, dport=443) + support.handshake(
            sport=40001, dport=80
        )
        path = self.write(frames)
        code, out, _ = self.run_cli("summarize", path, "--top", "0", "--no-color")
        self.assertEqual(code, 0)
        self.assertNotIn("more", out)

    def test_empty_capture_is_a_summary_not_an_error(self):
        path = self.write([])
        code, out, _ = self.run_cli("summarize", path, "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("0 frames", out)

    def test_missing_file_exits_two(self):
        code, out, err = self.run_cli("summarize", "/nonexistent/x.pcap")
        self.assertEqual(code, 2)
        self.assertIn("no such capture", err)

    def test_not_a_capture_exits_two(self):
        self.path.write_bytes(b"hello world, not a capture")
        code, _, err = self.run_cli("summarize", str(self.path))
        self.assertEqual(code, 2)
        self.assertIn("not a pcap or pcapng", err)

    def test_negative_top_is_rejected(self):
        path = self.write([])
        with self.assertRaises(SystemExit) as raised:
            self.run_cli("summarize", path, "--top", "-1")
        self.assertEqual(raised.exception.code, 2)


class ThresholdTests(Base):
    def test_retransmission_threshold_fails_the_run(self):
        frames = [
            (0.0, support.tcp_frame(support.A, support.B, 1, 2, 1001, 1, support.ACK, b"x" * 100)),
            (0.1, support.tcp_frame(support.A, support.B, 1, 2, 1001, 1, support.ACK, b"x" * 100)),
        ]
        path = self.write(frames)
        code, _, err = self.run_cli("summarize", path, "--max-retransmit-ratio", "10")
        self.assertEqual(code, 1)
        self.assertIn("retransmissions 50.0% exceed the 10.0% limit", err)

    def test_threshold_not_reached_passes(self):
        frames = [
            (0.0, support.tcp_frame(support.A, support.B, 1, 2, 1001, 1, support.ACK, b"x" * 100)),
            (0.1, support.tcp_frame(support.A, support.B, 1, 2, 1001, 1, support.ACK, b"x" * 100)),
        ]
        path = self.write(frames)
        code, _, err = self.run_cli("summarize", path, "--max-retransmit-ratio", "80")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")

    def test_dns_error_threshold(self):
        path = self.write(support.dns_exchange(1, "gone.example", rcode=3))
        code, _, err = self.run_cli("summarize", path, "--max-dns-error-ratio", "50")
        self.assertEqual(code, 1)
        self.assertIn("DNS errors 100.0%", err)

    def test_reset_threshold_counts_segments_not_data(self):
        frames = [
            (0.0, support.tcp_frame(support.A, support.B, 1, 2, 0, 0, support.SYN)),
            (0.1, support.tcp_frame(support.B, support.A, 2, 1, 0, 1, support.RST | support.ACK)),
        ]
        path = self.write(frames)
        code, _, err = self.run_cli("summarize", path, "--max-rst-ratio", "10")
        self.assertEqual(code, 1)
        self.assertIn("resets 50.0%", err)

    def test_percentage_out_of_range_is_a_usage_error(self):
        path = self.write([])
        with self.assertRaises(SystemExit) as raised:
            self.run_cli("summarize", path, "--max-rst-ratio", "101")
        self.assertEqual(raised.exception.code, 2)


class FlowsTests(Base):
    def test_flows_lists_conversations(self):
        frames = support.handshake() + support.handshake(sport=40001, dport=80)
        path = self.write(frames)
        code, out, _ = self.run_cli("flows", path, "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("flows   2", out)
        self.assertIn("192.0.2.10:40000", out)

    def test_host_filter(self):
        frames = support.handshake() + support.dns_exchange(1, "x.example", start=2.0)
        path = self.write(frames)
        code, out, _ = self.run_cli("flows", path, "--host", "198.51.100.20", "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("flows   2", out)

    def test_port_filter_selects_one_flow(self):
        frames = support.handshake() + support.handshake(sport=40001, dport=80)
        path = self.write(frames)
        code, out, _ = self.run_cli("flows", path, "--port", "80", "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("flows   1", out)
        self.assertNotIn("192.0.2.10:40000", out)

    def test_no_match_is_reported(self):
        path = self.write(support.handshake())
        code, out, _ = self.run_cli("flows", path, "--port", "9999", "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("no matching flows", out)

    def test_flows_json_respects_the_filter(self):
        frames = support.handshake() + support.handshake(sport=40001, dport=80)
        path = self.write(frames)
        code, out, _ = self.run_cli("flows", path, "--port", "80", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(len(payload["conversations"]), 1)
        self.assertEqual(payload["conversations"][0]["b"], "198.51.100.20:80")


class UsageTests(unittest.TestCase):
    def test_version(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as raised:
            cli.main(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), "pcaptally 0.1.0")

    def test_no_command_prints_help_and_exits_two(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main([])
        self.assertEqual(code, 2)
        self.assertIn("summarize", out.getvalue())


if __name__ == "__main__":
    unittest.main()
