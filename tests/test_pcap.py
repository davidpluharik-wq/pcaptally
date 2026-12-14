from __future__ import annotations

import io
import struct
import unittest

from pcaptally import pcap
from tests import support


class PcapTests(unittest.TestCase):
    def test_little_endian_microseconds(self):
        data = support.pcap_file([(1.5, b"first"), (2.25, b"second")])
        frames, info = pcap.read_all(io.BytesIO(data))
        self.assertEqual(info.format, "pcap")
        self.assertEqual([frame.number for frame in frames], [1, 2])
        self.assertEqual([frame.data for frame in frames], [b"first", b"second"])
        self.assertAlmostEqual(frames[0].timestamp, 1.5)
        self.assertAlmostEqual(frames[1].timestamp, 2.25)
        self.assertEqual(info.linktypes, [1])
        self.assertEqual(frames[0].linktype_name, "EN10MB")

    def test_big_endian_nanoseconds(self):
        data = support.pcap_file([(10.123456789, b"x")], nanosecond=True, endian=">")
        frames, _ = pcap.read_all(io.BytesIO(data))
        self.assertEqual(len(frames), 1)
        self.assertAlmostEqual(frames[0].timestamp, 10.123456789, places=6)

    def test_captured_shorter_than_original_is_flagged(self):
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 60, 1)
        record = struct.pack("<IIII", 0, 0, 4, 1500) + b"abcd"
        frames, _ = pcap.read_all(io.BytesIO(header + record))
        self.assertEqual(frames[0].captured, 4)
        self.assertEqual(frames[0].original, 1500)
        self.assertTrue(frames[0].truncated)

    def test_unknown_link_type_is_reported_not_rejected(self):
        data = support.pcap_file([(0.0, b"\0" * 16)], linktype=147)
        frames, info = pcap.read_all(io.BytesIO(data))
        self.assertEqual(frames[0].linktype_name, "LINKTYPE_147")
        self.assertEqual(info.linktypes, [147])

    def test_empty_capture(self):
        frames, info = pcap.read_all(io.BytesIO(support.pcap_file([])))
        self.assertEqual(frames, [])
        self.assertEqual(info.frames, 0)

    def test_not_a_capture(self):
        with self.assertRaises(pcap.CaptureError) as raised:
            pcap.read_all(io.BytesIO(b"GET / HTTP/1.1\r\n"))
        self.assertIn("not a pcap or pcapng", str(raised.exception))

    def test_truncated_packet_data(self):
        data = support.pcap_file([(0.0, b"abcdef")])
        with self.assertRaises(pcap.CaptureError) as raised:
            pcap.read_all(io.BytesIO(data[:-2]))
        self.assertIn("packet 1 data", str(raised.exception))

    def test_missing_file(self):
        with self.assertRaises(pcap.CaptureError):
            pcap.open_capture("/nonexistent/capture.pcap")


class PcapngTests(unittest.TestCase):
    def test_enhanced_packets_and_default_resolution(self):
        data = support.pcapng_file([(3.5, b"one"), (4.0, b"two")])
        frames, info = pcap.read_all(io.BytesIO(data))
        self.assertEqual(info.format, "pcapng")
        self.assertEqual([frame.data for frame in frames], [b"one", b"two"])
        self.assertAlmostEqual(frames[0].timestamp, 3.5)
        self.assertEqual(len(info.interfaces), 1)

    def test_nanosecond_resolution_option(self):
        data = support.pcapng_file([(1.000000001, b"x")], resolution=1_000_000_000)
        frames, info = pcap.read_all(io.BytesIO(data))
        self.assertEqual(info.interfaces[0].resolution, 1_000_000_000)
        self.assertAlmostEqual(frames[0].timestamp, 1.000000001, places=9)

    def test_millisecond_resolution_option(self):
        data = support.pcapng_file([(2.5, b"x")], resolution=1_000)
        frames, info = pcap.read_all(io.BytesIO(data))
        self.assertEqual(info.interfaces[0].resolution, 1_000)
        self.assertAlmostEqual(frames[0].timestamp, 2.5, places=3)

    def test_big_endian_section(self):
        data = support.pcapng_file([(7.25, b"be")], endian=">")
        frames, _ = pcap.read_all(io.BytesIO(data))
        self.assertEqual(frames[0].data, b"be")
        self.assertAlmostEqual(frames[0].timestamp, 7.25)

    def test_two_interfaces(self):
        # Build a section with an Ethernet and a raw-IP interface by hand.
        shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        out = support._block(0x0A0D0D0A, shb)
        out += support._block(1, struct.pack("<HHI", 1, 0, 65535) + b"\0\0\0\0")
        out += support._block(1, struct.pack("<HHI", 101, 0, 65535) + b"\0\0\0\0")
        payload = support.ipv4(support.A, support.B, 17, b"\0" * 8)
        for interface, data in ((0, b"ethernet"), (1, payload)):
            body = struct.pack("<IIIII", interface, 0, 0, len(data), len(data)) + data
            out += support._block(6, body)
        frames, info = pcap.read_all(io.BytesIO(out))
        self.assertEqual([frame.interface for frame in frames], [0, 1])
        self.assertEqual([frame.linktype for frame in frames], [1, 101])
        self.assertEqual(info.linktypes, [1, 101])

    def test_section_header_inside_the_file_resets_interfaces(self):
        first = support.pcapng_file([(1.0, b"a")])
        second = support.pcapng_file([(2.0, b"b")])
        frames, info = pcap.read_all(io.BytesIO(first + second))
        self.assertEqual([frame.data for frame in frames], [b"a", b"b"])
        self.assertEqual(len(info.interfaces), 1)

    def test_simple_packet_block(self):
        shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        out = support._block(0x0A0D0D0A, shb)
        out += support._block(1, struct.pack("<HHI", 1, 0, 65535) + b"\0\0\0\0")
        out += support._block(3, struct.pack("<I", 8) + b"abcdefgh")
        frames, _ = pcap.read_all(io.BytesIO(out))
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].data, b"abcdefgh")
        self.assertEqual(frames[0].original, 8)
        self.assertFalse(frames[0].truncated)
        self.assertEqual(frames[0].timestamp, 0.0)

    def test_simple_packet_block_shorter_than_it_claims(self):
        shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        out = support._block(0x0A0D0D0A, shb)
        out += support._block(1, struct.pack("<HHI", 1, 0, 65535) + b"\0\0\0\0")
        out += support._block(3, struct.pack("<I", 1500) + b"abcdefgh")
        frames, _ = pcap.read_all(io.BytesIO(out))
        self.assertEqual(frames[0].captured, 8)
        self.assertEqual(frames[0].original, 1500)
        self.assertTrue(frames[0].truncated)

    def test_block_length_trailer_mismatch(self):
        data = bytearray(support.pcapng_file([(1.0, b"a")]))
        data[-1] ^= 0xFF
        with self.assertRaises(pcap.CaptureError) as raised:
            pcap.read_all(io.BytesIO(bytes(data)))
        self.assertIn("does not match its trailer", str(raised.exception))

    def test_packet_referencing_unknown_interface(self):
        shb = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        out = support._block(0x0A0D0D0A, shb)
        body = struct.pack("<IIIII", 0, 0, 0, 1, 1) + b"x"
        out += support._block(6, body)
        with self.assertRaises(pcap.CaptureError) as raised:
            pcap.read_all(io.BytesIO(out))
        self.assertIn("interface 0", str(raised.exception))

    def test_truncated_block_body(self):
        data = support.pcapng_file([(1.0, b"abcd")])
        with self.assertRaises(pcap.CaptureError):
            pcap.read_all(io.BytesIO(data[:-8]))


if __name__ == "__main__":
    unittest.main()
