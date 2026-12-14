from __future__ import annotations

import struct
import unittest

from pcaptally import decode
from pcaptally.pcap import Frame
from tests import support


def frame(data: bytes, linktype: int = 1, number: int = 1) -> Frame:
    return Frame(
        number=number,
        timestamp=0.0,
        captured=len(data),
        original=len(data),
        linktype=linktype,
        data=data,
    )


class LinkLayerTests(unittest.TestCase):
    def test_ethernet_ipv4_tcp(self):
        data = support.tcp_frame(support.A, support.B, 40000, 443, 1000, 0, support.SYN)
        packet = decode.decode(frame(data))
        self.assertEqual(packet.version, 4)
        self.assertEqual((packet.src, packet.dst), (support.A, support.B))
        self.assertEqual((packet.sport, packet.dport), (40000, 443))
        self.assertTrue(packet.syn)
        self.assertFalse(packet.rst)
        self.assertEqual(packet.payload_length, 0)

    def test_single_vlan_tag(self):
        inner = support.ipv4(
            support.A, support.B, 6, support.tcp(support.A, support.B, 1, 2, 0, 0, support.SYN)
        )
        data = support.ethernet(inner, vlans=[42])
        packet = decode.decode(frame(data))
        self.assertEqual(packet.dport, 2)

    def test_double_vlan_tag_keeps_the_inner_ethertype(self):
        inner = support.ipv4(
            support.A, support.B, 17, support.udp(support.A, support.B, 5000, 5001, b"x")
        )
        data = support.ethernet(inner, vlans=[100, 200])
        packet = decode.decode(frame(data))
        self.assertEqual((packet.sport, packet.dport), (5000, 5001))

    def test_linux_cooked_v1(self):
        inner = support.ipv4(support.A, support.B, 17, support.udp(support.A, support.B, 1, 2, b""))
        header = b"\0\0\0\1\0\6" + b"\xaa" * 6 + b"\0\0" + struct.pack("!H", 0x0800)
        packet = decode.decode(frame(header + inner, linktype=113))
        self.assertEqual(packet.protocol, "udp")

    def test_linux_cooked_v2(self):
        inner = support.ipv4(support.A, support.B, 17, support.udp(support.A, support.B, 1, 2, b""))
        header = struct.pack("!HHIHBB", 0x0800, 0, 1, 1, 0, 6) + b"\0" * 8
        packet = decode.decode(frame(header + inner, linktype=276))
        self.assertEqual(packet.protocol, "udp")

    def test_loopback_null_header(self):
        inner = support.ipv4(support.A, support.B, 17, support.udp(support.A, support.B, 1, 2, b""))
        packet = decode.decode(frame(support.loopback_null(inner), linktype=0))
        self.assertEqual(packet.src, support.A)

    def test_raw_ip_without_a_link_header(self):
        inner = support.ipv4(support.A, support.B, 17, support.udp(support.A, support.B, 1, 2, b""))
        packet = decode.decode(frame(inner, linktype=101))
        self.assertEqual(packet.protocol, "udp")

    def test_non_ip_ethertype_is_rejected(self):
        data = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0806) + b"\0" * 28
        with self.assertRaises(decode.DecodeError) as raised:
            decode.decode(frame(data))
        self.assertIn("not an IP packet", str(raised.exception))

    def test_unsupported_link_type(self):
        with self.assertRaises(decode.DecodeError) as raised:
            decode.decode(frame(b"\0" * 40, linktype=147))
        self.assertIn("unsupported link type", str(raised.exception))


class NetworkLayerTests(unittest.TestCase):
    def test_ipv4_fragment_with_offset_has_no_transport_header(self):
        data = support.ethernet(
            support.ipv4(support.A, support.B, 6, b"\0" * 24, fragment_offset=10)
        )
        packet = decode.decode(frame(data))
        self.assertEqual(packet.protocol, "fragment")
        self.assertTrue(packet.fragmented)
        self.assertEqual(packet.sport, None)

    def test_ipv4_more_fragments_keeps_the_transport_header(self):
        data = support.ethernet(
            support.ipv4(
                support.A,
                support.B,
                17,
                support.udp(support.A, support.B, 9, 53, b"abcd"),
                flags=1,
            )
        )
        packet = decode.decode(frame(data))
        self.assertEqual(packet.protocol, "udp")
        self.assertTrue(packet.fragmented)
        self.assertEqual(packet.dport, 53)

    def test_ipv6_tcp(self):
        data = support.tcp_frame6(support.A6, support.B6, 40000, 443, 1, 0, support.SYN)
        packet = decode.decode(frame(data))
        self.assertEqual((packet.src, packet.dst), (support.A6, support.B6))
        self.assertEqual(packet.protocol, "tcp")

    def test_ipv6_hop_by_hop_header_is_skipped(self):
        inner = support.tcp(support.A6, support.B6, 1, 2, 0, 0, support.SYN)
        hop = bytes([6, 0]) + b"\0" * 6
        data = support.ipv6(support.A6, support.B6, 0, hop + inner)
        packet = decode.decode(frame(data, linktype=101))
        self.assertEqual(packet.protocol, "tcp")

    def test_ipv6_fragment_header_with_offset(self):
        fragment = struct.pack("!BBHI", 6, 0, 0x0010, 1)
        data = support.ipv6(support.A6, support.B6, 44, fragment)
        packet = decode.decode(frame(data, linktype=101))
        self.assertEqual(packet.protocol, "fragment")

    def test_ipv4_total_length_zero_uses_the_buffer(self):
        # TSO captures sometimes record a zero total length. The decoder should not
        # claim there is no payload because of it.
        packet_bytes = support.tcp(support.A, support.B, 1, 2, 0, 0, support.ACK, b"hello")
        header = bytearray(support.ipv4(support.A, support.B, 6, packet_bytes))
        header[2:4] = b"\0\0"
        packet = decode.decode(frame(support.ethernet(bytes(header))))
        self.assertEqual(packet.payload, b"hello")


class TransportLayerTests(unittest.TestCase):
    def test_tcp_header_length_beyond_the_segment(self):
        segment = bytearray(support.tcp(support.A, support.B, 1, 2, 0, 0, support.ACK))
        segment[12] = 15 << 4
        with self.assertRaises(decode.DecodeError) as raised:
            decode.decode(
                frame(support.ethernet(support.ipv4(support.A, support.B, 6, bytes(segment))))
            )
        self.assertIn("header claims", str(raised.exception))

    def test_udp_length_beyond_the_datagram(self):
        datagram = bytearray(support.udp(support.A, support.B, 1, 2, b"x"))
        datagram[4:6] = struct.pack("!H", 9000)
        with self.assertRaises(decode.DecodeError) as raised:
            decode.decode(
                frame(support.ethernet(support.ipv4(support.A, support.B, 17, bytes(datagram))))
            )
        self.assertIn("exceeds", str(raised.exception))

    def test_short_ipv4_header(self):
        with self.assertRaises(decode.DecodeError):
            decode.decode(frame(support.ethernet(b"\x45\0\0")))

    def test_icmp_payload(self):
        data = support.ethernet(support.ipv4(support.A, support.B, 1, support.icmp(8, 0, b"ping")))
        packet = decode.decode(frame(data))
        self.assertEqual(packet.protocol, "icmp")
        self.assertEqual(packet.payload, b"ping")

    def test_unknown_ip_protocol(self):
        data = support.ethernet(support.ipv4(support.A, support.B, 47, b"gre?"))
        packet = decode.decode(frame(data))
        self.assertEqual(packet.protocol, "other")

    def test_truncated_payload_stops_at_the_captured_length(self):
        full = support.tcp_frame(support.A, support.B, 1, 2, 0, 0, support.ACK, b"0123456789")
        data = full[: 14 + 20 + 20 + 4]
        packet = decode.decode(frame(data))
        self.assertEqual(packet.payload, b"0123")


class DnsTests(unittest.TestCase):
    def test_query_round_trip(self):
        payload = support.dns_query(7, "example.com")
        packet = decode.decode(frame(support.udp_frame(support.A, support.B, 50000, 53, payload)))
        message = decode.parse_dns(packet)
        self.assertIsNotNone(message)
        self.assertEqual(message.name, "example.com")
        self.assertFalse(message.is_response)
        self.assertEqual(message.qtype, 1)

    def test_nxdomain_response(self):
        payload = support.dns_response(7, "missing.example", rcode=3)
        packet = decode.decode(frame(support.udp_frame(support.B, support.A, 53, 50000, payload)))
        message = decode.parse_dns(packet)
        self.assertTrue(message.is_response)
        self.assertTrue(message.failed)
        self.assertEqual(message.rcode, 3)

    def test_compressed_answer_name(self):
        payload = support.dns_response(9, "example.com", answers=[support.dns_a("192.0.2.1")])
        message = decode.decode_dns(payload)
        self.assertEqual(message.answers, ((1, b"\xc0\x00\x02\x01"),))

    def test_compression_pointer_loop_is_rejected(self):
        payload = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + b"\0\1\0\1"
        with self.assertRaises(decode.DecodeError) as raised:
            decode.decode_dns(payload)
        self.assertIn("loop", str(raised.exception))

    def test_pointer_outside_message_is_rejected(self):
        payload = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\xff" + b"\0\1\0\1"
        with self.assertRaises(decode.DecodeError) as raised:
            decode.decode_dns(payload)
        self.assertIn("outside", str(raised.exception))

    def test_message_shorter_than_header(self):
        with self.assertRaises(decode.DecodeError):
            decode.decode_dns(b"\0" * 11)

    def test_tcp_dns_uses_the_length_prefix(self):
        message = support.dns_query(11, "tcp.example")
        payload = struct.pack("!H", len(message)) + message
        packet = decode.decode(
            frame(
                support.ethernet(
                    support.ipv4(
                        support.A,
                        support.B,
                        6,
                        support.tcp(support.A, support.B, 50000, 53, 1, 0, support.ACK, payload),
                    )
                )
            )
        )
        parsed = decode.parse_dns(packet)
        self.assertEqual(parsed.name, "tcp.example")

    def test_non_dns_udp_is_ignored(self):
        packet = decode.decode(frame(support.udp_frame(support.A, support.B, 5000, 443, b"x" * 20)))
        self.assertIsNone(decode.parse_dns(packet))

    def test_malformed_dns_is_an_error_not_a_crash(self):
        packet = decode.decode(frame(support.udp_frame(support.A, support.B, 5000, 53, b"short")))
        with self.assertRaises(decode.DecodeError):
            decode.parse_dns(packet)


if __name__ == "__main__":
    unittest.main()
