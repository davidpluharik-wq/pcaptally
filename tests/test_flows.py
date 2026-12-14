from __future__ import annotations

import io
import struct
import unittest

from pcaptally import flows, pcap
from tests import support


def analyze(frames, linktype: int = 1):
    data = support.pcap_file(frames, linktype=linktype)
    tally = flows.Tally()
    with pcap.open_capture(io.BytesIO(data)) as reader:
        for frame in reader:
            tally.add_frame(frame)
    return tally.summary()


class ConversationTests(unittest.TestCase):
    def test_direction_follows_the_first_packet(self):
        summary = analyze(support.handshake())
        self.assertEqual(len(summary.transport_conversations), 1)
        conversation = summary.transport_conversations[0]
        self.assertEqual(str(conversation.a), "192.0.2.10:40000")
        self.assertEqual(str(conversation.b), "198.51.100.20:443")
        self.assertEqual(conversation.a_to_b.frames, 2)
        self.assertEqual(conversation.b_to_a.frames, 1)
        self.assertEqual(conversation.frames, 3)
        self.assertEqual(conversation.bytes, 162)

    def test_reversed_first_packet_orients_the_conversation_the_other_way(self):
        frames = support.handshake()
        summary = analyze([frames[1], frames[0], frames[2]])
        conversation = summary.transport_conversations[0]
        self.assertEqual(str(conversation.a), "198.51.100.20:443")
        self.assertEqual(conversation.b_to_a.frames, 2)

    def test_same_hosts_different_ports_stay_separate(self):
        frames = support.handshake(dport=443) + support.handshake(dport=80, sport=40001)
        summary = analyze(frames)
        self.assertEqual(len(summary.transport_conversations), 2)
        ports = {conversation.a.port for conversation in summary.transport_conversations}
        self.assertEqual(ports, {40000, 40001})

    def test_icmp_joins_the_ip_conversation_but_not_a_transport_one(self):
        frames = [
            (
                0.0,
                support.ethernet(
                    support.ipv4(support.A, support.B, 1, support.icmp(8, 0, b"x" * 8))
                ),
            ),
            (
                0.1,
                support.ethernet(
                    support.ipv4(support.B, support.A, 1, support.icmp(0, 0, b"x" * 8))
                ),
            ),
        ]
        summary = analyze(frames)
        self.assertEqual(summary.transport_conversations, [])
        self.assertEqual(len(summary.ip_conversations), 1)
        conversation = summary.ip_conversations[0]
        self.assertEqual((conversation.a_to_b.frames, conversation.b_to_a.frames), (1, 1))

    def test_ipv6_and_ipv4_are_separate_conversations(self):
        frames = [
            (0.0, support.tcp_frame6(support.A6, support.B6, 1, 2, 0, 0, support.SYN)),
            (0.1, support.tcp_frame(support.A, support.B, 1, 2, 0, 0, support.SYN)),
        ]
        summary = analyze(frames)
        self.assertEqual(summary.versions, {6: 1, 4: 1})
        self.assertEqual(len(summary.ip_conversations), 2)

    def test_host_totals_count_both_sides(self):
        summary = analyze(support.handshake())
        hosts = {host.address: host for host in summary.hosts}
        self.assertEqual(hosts[support.A].frames, 3)
        self.assertEqual(hosts[support.B].frames, 3)
        self.assertEqual(hosts[support.A].bytes + hosts[support.B].bytes, 2 * 162)


class TcpHealthTests(unittest.TestCase):
    def data(self, seq: int, payload: bytes, flags: int = support.ACK):
        return support.tcp_frame(support.A, support.B, 40000, 443, seq, 1, flags, payload)

    def test_exact_duplicate_is_a_retransmission(self):
        summary = analyze([(0.0, self.data(1001, b"x" * 100)), (0.1, self.data(1001, b"x" * 100))])
        self.assertEqual(summary.tcp.retransmissions, 1)
        self.assertEqual(summary.tcp.data_segments, 2)
        self.assertEqual(summary.tcp.retransmission_rate, 0.5)

    def test_segment_starting_below_the_mark_and_ending_above_is_out_of_order(self):
        # Wireshark calls this "out-of-order": it starts inside seen sequence space
        # but carries bytes beyond the highest end.
        summary = analyze([(0.0, self.data(1001, b"x" * 100)), (0.1, self.data(1051, b"y" * 100))])
        self.assertEqual(summary.tcp.out_of_order, 1)
        self.assertEqual(summary.tcp.retransmissions, 0)

    def test_late_segment_below_the_mark_counts_as_a_retransmission(self):
        # Also Wireshark's rule: end 1101 is at or below the 1201 high-water mark, so it
        # is reported as a retransmission even though its bytes had not been seen.
        summary = analyze(
            [
                (0.0, self.data(1101, b"c" * 100)),
                (0.1, self.data(1001, b"a" * 100)),
            ]
        )
        self.assertEqual(summary.tcp.retransmissions, 1)
        self.assertEqual(summary.tcp.out_of_order, 0)

    def test_duplicate_inside_a_later_range(self):
        summary = analyze(
            [
                (0.0, self.data(1001, b"a" * 100)),
                (0.1, self.data(1101, b"b" * 100)),
                (0.2, self.data(1051, b"c" * 50)),
            ]
        )
        self.assertEqual(summary.tcp.retransmissions, 1)
        self.assertEqual(summary.tcp.out_of_order, 0)

    def test_reset_and_syn_accounting(self):
        summary = analyze(
            [
                (0.0, support.tcp_frame(support.A, support.B, 40000, 443, 1, 0, support.SYN)),
                (0.1, support.tcp_frame(support.B, support.A, 443, 40000, 1, 2, support.RST)),
                (
                    0.2,
                    support.tcp_frame(
                        support.A, support.B, 40000, 443, 2, 2, support.FIN | support.ACK
                    ),
                ),
            ]
        )
        self.assertEqual(summary.tcp.connections, 1)
        self.assertEqual(summary.tcp.syns, 1)
        self.assertEqual(summary.tcp.resets, 1)
        self.assertEqual(summary.tcp.fins, 1)
        self.assertEqual(summary.tcp.retransmission_rate, 0.0)

    def test_retransmission_is_tracked_per_direction(self):
        summary = analyze(
            [
                (
                    0.0,
                    support.tcp_frame(
                        support.A, support.B, 40000, 443, 1001, 1, support.ACK, b"a" * 10
                    ),
                ),
                (
                    0.1,
                    support.tcp_frame(
                        support.B, support.A, 443, 40000, 5001, 1011, support.ACK, b"b" * 10
                    ),
                ),
                (
                    0.2,
                    support.tcp_frame(
                        support.A, support.B, 40000, 443, 1001, 1, support.ACK, b"a" * 10
                    ),
                ),
            ]
        )
        conversation = summary.transport_conversations[0]
        self.assertEqual(conversation.a_to_b.retransmissions, 1)
        self.assertEqual(conversation.b_to_a.retransmissions, 0)


class DnsHealthTests(unittest.TestCase):
    def test_query_and_response_are_matched_in_time(self):
        summary = analyze(support.dns_exchange(42, "example.com"))
        self.assertEqual(summary.dns.queries, 1)
        self.assertEqual(summary.dns.responses, 1)
        self.assertEqual(summary.dns.matched, 1)
        self.assertEqual(summary.dns.unanswered, 0)
        self.assertAlmostEqual(summary.dns.median_response_ms(), 2.0)

    def test_nxdomain_counts_as_an_error(self):
        summary = analyze(support.dns_exchange(1, "gone.example", rcode=3))
        self.assertEqual(summary.dns.by_rcode[3], 1)
        self.assertEqual(summary.dns.errors, 1)
        self.assertEqual(summary.dns.error_rate, 1.0)
        self.assertEqual(summary.dns.failed_names["gone.example"], 1)

    def test_query_without_a_response_in_the_window_is_unanswered(self):
        frames = [
            (
                0.0,
                support.udp_frame(
                    support.A, support.B, 50000, 53, support.dns_query(5, "slow.example")
                ),
            )
        ]
        summary = analyze(frames)
        self.assertEqual(summary.dns.unanswered, 1)
        self.assertEqual(summary.dns.matched, 0)
        self.assertEqual(summary.dns.unanswered_rate, 1.0)

    def test_response_without_a_query_is_counted_separately(self):
        frames = [
            (
                0.0,
                support.udp_frame(
                    support.B, support.A, 53, 50000, support.dns_response(5, "x.example")
                ),
            )
        ]
        summary = analyze(frames)
        self.assertEqual(summary.dns.unmatched_responses, 1)
        self.assertEqual(summary.dns.unanswered, 0)

    def test_two_queries_with_the_same_id_match_by_name(self):
        frames = support.dns_exchange(7, "one.example", start=0.0) + support.dns_exchange(
            7, "two.example", start=0.5
        )
        summary = analyze(frames)
        self.assertEqual(summary.dns.matched, 2)
        self.assertEqual(summary.dns.unanswered, 0)

    def test_qtypes_and_names_are_tallied(self):
        frames = support.dns_exchange(1, "a.example") + [
            (
                0.5,
                support.udp_frame(
                    support.A,
                    support.B,
                    50001,
                    53,
                    support.dns_query(2, "v6.example", qtype=28),
                ),
            )
        ]
        summary = analyze(frames)
        self.assertEqual(summary.dns.by_qtype[1], 1)
        self.assertEqual(summary.dns.by_qtype[28], 1)
        self.assertEqual(summary.dns.query_names["a.example"], 1)

    def test_response_time_is_measured_from_the_matching_query(self):
        frames = [
            (
                10.0,
                support.udp_frame(
                    support.A, support.B, 50000, 53, support.dns_query(1, "t.example")
                ),
            ),
            (
                10.25,
                support.udp_frame(
                    support.B, support.A, 53, 50000, support.dns_response(1, "t.example")
                ),
            ),
        ]
        summary = analyze(frames)
        self.assertAlmostEqual(summary.dns.median_response_ms(), 250.0)


class RobustnessTests(unittest.TestCase):
    def test_malformed_packets_are_counted_not_fatal(self):
        frames = [
            (0.0, b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00" + b"\x45\0\0"),
            (0.1, support.tcp_frame(support.A, support.B, 1, 2, 0, 0, support.SYN)),
        ]
        summary = analyze(frames)
        self.assertEqual(summary.frames, 2)
        self.assertEqual(summary.protocols["tcp"][0], 1)
        self.assertTrue(any("IPv4" in reason for reason in summary.errors))

    def test_non_ip_frames_are_separated_from_errors(self):
        arp = b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x06" + b"\0" * 28
        summary = analyze([(0.0, arp)])
        self.assertEqual(summary.non_ip_frames, 1)

    def test_truncated_frames_keep_their_original_length(self):
        frame_data = support.tcp_frame(support.A, support.B, 1, 2, 0, 0, support.SYN, b"x" * 40)
        data = bytearray(support.pcap_file([(0.0, frame_data)]))
        # Rewrite the on-wire length of the only packet to say the frame was larger.
        data[24 + 12 : 24 + 16] = struct.pack("<I", 200)
        tally = flows.Tally()
        with pcap.open_capture(io.BytesIO(bytes(data))) as reader:
            for frame in reader:
                tally.add_frame(frame)
        summary = tally.summary()
        self.assertEqual(summary.truncated_frames, 1)
        self.assertEqual(summary.bytes, 200)

    def test_empty_capture_summarizes_to_zero(self):
        summary = analyze([])
        self.assertEqual((summary.frames, summary.bytes), (0, 0))
        self.assertEqual(summary.duration, 0.0)

    def test_summary_is_stable_when_called_twice(self):
        tally = flows.Tally()
        with pcap.open_capture(
            io.BytesIO(support.pcap_file(support.dns_exchange(1, "x.example")))
        ) as reader:
            for frame in reader:
                tally.add_frame(frame)
        first = tally.summary()
        second = tally.summary()
        self.assertEqual(first.dns.unanswered, second.dns.unanswered)


if __name__ == "__main__":
    unittest.main()
