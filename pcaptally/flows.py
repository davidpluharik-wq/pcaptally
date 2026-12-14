"""Aggregate decoded packets into conversations, TCP health and DNS health.

Two questions drive the design. First, which pairs of hosts are talking, and how much —
that has to agree with Wireshark's conversation counters, so bytes are on-wire bytes and a
conversation merges both directions. Second, is the TCP layer healthy — so each direction
tracks sequence space and can tell a retransmission from an out-of-order segment, which is
the difference between a lossy path and a path reordering packets.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from .decode import DecodeError, DnsMessage, Packet, decode, parse_dns
from .pcap import CaptureInfo, Frame

__all__ = [
    "Conversation",
    "Direction",
    "DnsStats",
    "Endpoint",
    "Summary",
    "Tally",
    "TcpStats",
]

RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


@dataclass(frozen=True)
class Endpoint:
    address: str
    port: Optional[int] = None

    def __str__(self) -> str:
        if self.port is None:
            return self.address
        if ":" in self.address:
            return "[{}]:{}".format(self.address, self.port)
        return "{}:{}".format(self.address, self.port)


@dataclass
class Direction:
    frames: int = 0
    bytes: int = 0
    payload_bytes: int = 0
    data_segments: int = 0
    retransmissions: int = 0
    out_of_order: int = 0
    resets: int = 0
    syns: int = 0
    fins: int = 0
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None
    max_end: int = 0
    seen_syn: bool = False

    def observe_time(self, timestamp: float) -> None:
        if self.first_ts is None or timestamp < self.first_ts:
            self.first_ts = timestamp
        if self.last_ts is None or timestamp > self.last_ts:
            self.last_ts = timestamp

    def classify(self, start: int, length: int) -> str:
        """Classify a payload segment against the highest sequence end seen so far.

        This is the rule Wireshark applies, and matching it matters more than inventing a
        better one: a segment that ends at or below the high-water mark is reported as a
        retransmission, a segment that starts below it but extends past it is out of
        order. Only the high-water mark is needed, so a capture with out-of-order traffic
        does not make the tracker remember every byte range.
        """

        if length <= 0:
            return "empty"
        end = start + length
        if end <= self.max_end:
            return "retransmission"
        if start < self.max_end:
            return "out_of_order"
        return "new"

    def cover(self, start: int, end: int) -> None:
        if end > self.max_end:
            self.max_end = end


@dataclass
class Conversation:
    protocol: str
    a: Endpoint
    b: Endpoint
    a_to_b: Direction = field(default_factory=Direction)
    b_to_a: Direction = field(default_factory=Direction)

    @property
    def frames(self) -> int:
        return self.a_to_b.frames + self.b_to_a.frames

    @property
    def bytes(self) -> int:
        return self.a_to_b.bytes + self.b_to_a.bytes

    @property
    def payload_bytes(self) -> int:
        return self.a_to_b.payload_bytes + self.b_to_a.payload_bytes

    @property
    def retransmissions(self) -> int:
        return self.a_to_b.retransmissions + self.b_to_a.retransmissions

    @property
    def resets(self) -> int:
        return self.a_to_b.resets + self.b_to_a.resets

    @property
    def first_ts(self) -> float:
        stamps = [
            value for value in (self.a_to_b.first_ts, self.b_to_a.first_ts) if value is not None
        ]
        return min(stamps) if stamps else 0.0

    @property
    def last_ts(self) -> float:
        stamps = [
            value for value in (self.a_to_b.last_ts, self.b_to_a.last_ts) if value is not None
        ]
        return max(stamps) if stamps else 0.0

    @property
    def duration(self) -> float:
        return max(0.0, self.last_ts - self.first_ts)


def _endpoint_key(endpoint: Endpoint) -> Tuple[int, bytes, int]:
    """Sort key that keeps IPv4 and IPv6 comparable without string tricks."""

    try:
        address = ipaddress.ip_address(endpoint.address)
    except ValueError:
        return (0, endpoint.address.encode(), endpoint.port or -1)
    return (address.version, address.packed, -1 if endpoint.port is None else endpoint.port)


@dataclass
class DnsStats:
    queries: int = 0
    responses: int = 0
    matched: int = 0
    unanswered: int = 0
    unmatched_responses: int = 0
    truncated: int = 0
    by_rcode: Counter = field(default_factory=Counter)
    by_qtype: Counter = field(default_factory=Counter)
    query_names: Counter = field(default_factory=Counter)
    failed_names: Counter = field(default_factory=Counter)
    response_times: List[float] = field(default_factory=list)
    _pending: Dict[Tuple[int, str, int, str, int], float] = field(default_factory=dict)
    _finished: bool = False

    @property
    def errors(self) -> int:
        return sum(count for code, count in self.by_rcode.items() if code != 0)

    @property
    def error_rate(self) -> float:
        return self.errors / self.responses if self.responses else 0.0

    @property
    def unanswered_rate(self) -> float:
        return self.unanswered / self.queries if self.queries else 0.0

    def median_response_ms(self) -> Optional[float]:
        if not self.response_times:
            return None
        ordered = sorted(self.response_times)
        middle = len(ordered) // 2
        if len(ordered) % 2:
            value = ordered[middle]
        else:
            value = (ordered[middle - 1] + ordered[middle]) / 2
        return value * 1000.0

    def add(self, message: DnsMessage, packet: Packet, timestamp: float) -> None:
        if message.truncated:
            self.truncated += 1
        if not message.is_response:
            self.queries += 1
            self.by_qtype[message.qtype] += 1
            if message.name:
                self.query_names[message.name] += 1
            key = (
                message.qid,
                message.name,
                message.qtype,
                packet.src,
                packet.sport or 0,
            )
            self._pending.setdefault(key, timestamp)
            return
        self.responses += 1
        self.by_rcode[message.rcode] += 1
        if message.rcode:
            if message.name:
                self.failed_names[message.name] += 1
        key = (
            message.qid,
            message.name,
            message.qtype,
            packet.dst,
            packet.dport or 0,
        )
        sent = self._pending.pop(key, None)
        if sent is None:
            self.unmatched_responses += 1
            return
        self.matched += 1
        self.response_times.append(max(0.0, timestamp - sent))

    def finish(self) -> None:
        if self._finished:
            return
        self._finished = True
        self.unanswered = len(self._pending)
        self._pending.clear()


@dataclass
class TcpStats:
    packets: int = 0
    data_segments: int = 0
    retransmissions: int = 0
    out_of_order: int = 0
    resets: int = 0
    syns: int = 0
    fins: int = 0
    connections: int = 0

    @property
    def retransmission_rate(self) -> float:
        return self.retransmissions / self.data_segments if self.data_segments else 0.0

    @property
    def reset_rate(self) -> float:
        return self.resets / self.packets if self.packets else 0.0


@dataclass
class Host:
    address: str
    frames: int = 0
    bytes: int = 0


@dataclass
class Summary:
    frames: int
    bytes: int
    first_ts: Optional[float]
    last_ts: Optional[float]
    protocols: Dict[str, Tuple[int, int]]
    versions: Dict[int, int]
    truncated_frames: int
    non_ip_frames: int
    errors: Counter
    ip_conversations: List[Conversation]
    transport_conversations: List[Conversation]
    hosts: List[Host]
    tcp: TcpStats
    dns: DnsStats

    @property
    def duration(self) -> float:
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return max(0.0, self.last_ts - self.first_ts)


class Tally:
    """Accumulate one capture, in one pass, with bounded state."""

    def __init__(self) -> None:
        self.info = CaptureInfo()
        self.frames = 0
        self.bytes = 0
        self.first_ts: Optional[float] = None
        self.last_ts: Optional[float] = None
        self.truncated_frames = 0
        self.non_ip_frames = 0
        self.errors: Counter = Counter()
        self.protocols: Dict[str, List[int]] = {}
        self.versions: Counter = Counter()
        self._ip: Dict[Tuple[str, str], Conversation] = {}
        self._transport: Dict[Tuple[Endpoint, Endpoint], Conversation] = {}
        self._hosts: Dict[str, Host] = {}
        self.tcp = TcpStats()
        self.dns = DnsStats()

    def add_frame(self, frame: Frame) -> None:
        self.frames += 1
        self.bytes += frame.original
        if frame.truncated:
            self.truncated_frames += 1
        if self.first_ts is None or frame.timestamp < self.first_ts:
            self.first_ts = frame.timestamp
        if self.last_ts is None or frame.timestamp > self.last_ts:
            self.last_ts = frame.timestamp
        try:
            packet = decode(frame)
        except DecodeError as error:
            reason = str(error)
            if reason.startswith("not an IP packet") or reason.startswith("unsupported link"):
                self.non_ip_frames += 1
            self.errors[reason] += 1
            return
        self.add_packet(packet)

    def add_packet(self, packet: Packet) -> None:
        protocol = packet.protocol
        counts = self.protocols.setdefault(protocol, [0, 0])
        counts[0] += 1
        counts[1] += packet.frame.original
        self.versions[packet.version] += 1

        host = self._hosts.get(packet.src)
        if host is None:
            host = self._hosts[packet.src] = Host(packet.src)
        host.frames += 1
        host.bytes += packet.frame.original
        if packet.dst != packet.src:
            host = self._hosts.get(packet.dst)
            if host is None:
                host = self._hosts[packet.dst] = Host(packet.dst)
            host.frames += 1
            host.bytes += packet.frame.original

        self._add_ip(packet)
        if packet.has_ports:
            conversation = self._add_transport(packet)
            if packet.is_tcp:
                self._add_tcp(packet, conversation)
        if packet.protocol in ("udp", "tcp"):
            try:
                message = parse_dns(packet)
            except DecodeError as error:
                self.errors["dns: {}".format(error)] += 1
                message = None
            if message is not None:
                self.dns.add(message, packet, packet.frame.timestamp)

    def _add_ip(self, packet: Packet) -> None:
        key = tuple(sorted((packet.src, packet.dst)))
        conversation = self._ip.get(key)
        if conversation is None:
            conversation = self._ip[key] = Conversation(
                "ip", Endpoint(packet.src), Endpoint(packet.dst)
            )
        direction = (
            conversation.a_to_b if packet.src == conversation.a.address else conversation.b_to_a
        )
        direction.frames += 1
        direction.bytes += packet.frame.original
        direction.payload_bytes += packet.payload_length
        direction.observe_time(packet.frame.timestamp)

    def _add_transport(self, packet: Packet) -> Conversation:
        first = Endpoint(packet.src, packet.sport)
        second = Endpoint(packet.dst, packet.dport)
        key = (min(first, second, key=_endpoint_key), max(first, second, key=_endpoint_key))
        conversation = self._transport.get(key)
        if conversation is None:
            # The first packet decides who is A, like Wireshark's conversation view: the
            # client side of a handshake is not always the lower port.
            conversation = self._transport[key] = Conversation(packet.protocol, first, second)
        direction = conversation.a_to_b if first == conversation.a else conversation.b_to_a
        direction.frames += 1
        direction.bytes += packet.frame.original
        direction.payload_bytes += packet.payload_length
        direction.observe_time(packet.frame.timestamp)
        return conversation

    def _add_tcp(self, packet: Packet, conversation: Conversation) -> None:
        first = Endpoint(packet.src, packet.sport)
        direction = conversation.a_to_b if first == conversation.a else conversation.b_to_a
        self.tcp.packets += 1
        if packet.syn:
            self.tcp.syns += 1
            direction.syns += 1
            if not packet.tcp_flags & 0x10:
                direction.seen_syn = True
                self.tcp.connections += 1
        if packet.tcp_flags & 0x01:
            self.tcp.fins += 1
            direction.fins += 1
        if packet.rst:
            self.tcp.resets += 1
            direction.resets += 1
        if packet.payload:
            self.tcp.data_segments += 1
            direction.data_segments += 1
            verdict = direction.classify(packet.tcp_seq, len(packet.payload))
            if verdict == "retransmission":
                self.tcp.retransmissions += 1
                direction.retransmissions += 1
            elif verdict == "out_of_order":
                self.tcp.out_of_order += 1
                direction.out_of_order += 1
            direction.cover(packet.tcp_seq, packet.tcp_seq + len(packet.payload))

    def summary(self, top: int = 20) -> Summary:
        self.dns.finish()
        ip_conversations = sorted(
            self._ip.values(),
            key=lambda item: (-item.bytes, -item.frames, str(item.a), str(item.b)),
        )
        transport = sorted(
            self._transport.values(),
            key=lambda item: (-item.bytes, -item.frames, str(item.a), str(item.b)),
        )
        hosts = sorted(
            self._hosts.values(), key=lambda item: (-item.bytes, -item.frames, item.address)
        )
        del top  # the full lists are returned; rendering decides how many to print
        return Summary(
            frames=self.frames,
            bytes=self.bytes,
            first_ts=self.first_ts,
            last_ts=self.last_ts,
            protocols={name: (counts[0], counts[1]) for name, counts in self.protocols.items()},
            versions=dict(self.versions),
            truncated_frames=self.truncated_frames,
            non_ip_frames=self.non_ip_frames,
            errors=self.errors,
            ip_conversations=ip_conversations,
            transport_conversations=transport,
            hosts=hosts,
            tcp=self.tcp,
            dns=self.dns,
        )


def analyze(frames: Iterable[Frame]) -> Tally:
    tally = Tally()
    for frame in frames:
        tally.add_frame(frame)
    return tally
