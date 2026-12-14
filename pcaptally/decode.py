"""Decode link, network and transport headers, then DNS.

Bounds are checked at every step because capture files are untrusted input: a packet with
a header length larger than the frame, a UDP length that disagrees with the datagram, or a
DNS compression pointer that loops must produce a counted defect, never an exception that
ends the run or a read past the end of the buffer.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from .pcap import (
    LINKTYPE_ETHERNET,
    LINKTYPE_IPV4,
    LINKTYPE_IPV6,
    LINKTYPE_LINUX_SLL,
    LINKTYPE_LINUX_SLL2,
    LINKTYPE_NULL,
    LINKTYPE_RAW,
    Frame,
)

__all__ = [
    "DecodeError",
    "DnsMessage",
    "DnsQuestion",
    "Packet",
    "decode",
    "parse_dns",
]

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
VLAN_TYPES = (0x8100, 0x88A8, 0x9100)

PROTOCOL_TCP = 6
PROTOCOL_UDP = 17
PROTOCOL_ICMP = 1
PROTOCOL_ICMPV6 = 58

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


class DecodeError(Exception):
    """The frame cannot be decoded, or its headers contradict the buffer."""


@dataclass(frozen=True)
class Packet:
    """One decoded IP packet."""

    frame: Frame
    version: int
    src: str
    dst: str
    protocol: str
    sport: Optional[int] = None
    dport: Optional[int] = None
    tcp_flags: int = 0
    tcp_seq: int = 0
    tcp_ack: int = 0
    payload: bytes = b""
    fragmented: bool = False

    @property
    def is_tcp(self) -> bool:
        return self.protocol == "tcp"

    @property
    def is_udp(self) -> bool:
        return self.protocol == "udp"

    @property
    def has_ports(self) -> bool:
        return self.sport is not None and self.dport is not None

    @property
    def rst(self) -> bool:
        return self.is_tcp and bool(self.tcp_flags & TCP_RST)

    @property
    def syn(self) -> bool:
        return self.is_tcp and bool(self.tcp_flags & TCP_SYN)

    @property
    def payload_length(self) -> int:
        return len(self.payload)


@dataclass(frozen=True)
class DnsQuestion:
    name: str
    qtype: int


@dataclass(frozen=True)
class DnsMessage:
    """The parts of a DNS message this tool reports."""

    qid: int
    is_response: bool
    rcode: int
    questions: Tuple[DnsQuestion, ...]
    truncated: bool = False
    answers: Tuple[Tuple[int, bytes], ...] = field(default=())

    @property
    def name(self) -> str:
        return self.questions[0].name if self.questions else ""

    @property
    def qtype(self) -> int:
        return self.questions[0].qtype if self.questions else 0

    @property
    def failed(self) -> bool:
        return self.is_response and self.rcode != 0


def decode(frame: Frame) -> Packet:
    """Decode one frame into an IP packet.

    Raises ``DecodeError`` for anything that is not IPv4 or IPv6 over a link type this
    module understands, and for headers that do not fit in the bytes that were captured.
    """

    data = frame.data
    linktype = frame.linktype

    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            raise DecodeError("short Ethernet header")
        ethertype = struct.unpack("!H", data[12:14])[0]
        offset = 14
        seen = 0
        while ethertype in VLAN_TYPES:
            if len(data) < offset + 4:
                raise DecodeError("short VLAN tag")
            ethertype = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
            offset += 4
            seen += 1
            if seen > 3:
                raise DecodeError("more than three nested VLAN tags")
        return _network(data, offset, ethertype, frame)

    if linktype == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            raise DecodeError("short Linux cooked header")
        ethertype = struct.unpack("!H", data[14:16])[0]
        return _network(data, 16, ethertype, frame)

    if linktype == LINKTYPE_LINUX_SLL2:
        if len(data) < 20:
            raise DecodeError("short Linux cooked v2 header")
        ethertype = struct.unpack("!H", data[0:2])[0]
        return _network(data, 20, ethertype, frame)

    if linktype == LINKTYPE_NULL:
        if len(data) < 4:
            raise DecodeError("short loopback header")
        family_le = struct.unpack("<I", data[:4])[0]
        family_be = struct.unpack(">I", data[:4])[0]
        family = family_le if family_le in (2, 24, 28, 30) else family_be
        ethertype = ETHERTYPE_IPV6 if family in (24, 28, 30) else ETHERTYPE_IPV4
        return _network(data, 4, ethertype, frame)

    if linktype in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
        if not data:
            raise DecodeError("empty raw IP packet")
        version = data[0] >> 4
        ethertype = ETHERTYPE_IPV6 if version == 6 else ETHERTYPE_IPV4
        return _network(data, 0, ethertype, frame)

    raise DecodeError("unsupported link type {}".format(frame.linktype))


def _network(data: bytes, offset: int, ethertype: int, frame: Frame) -> Packet:
    if ethertype == ETHERTYPE_IPV4:
        return _ipv4(data, offset, frame)
    if ethertype == ETHERTYPE_IPV6:
        return _ipv6(data, offset, frame)
    raise DecodeError("not an IP packet (ethertype 0x{:04x})".format(ethertype))


def _ipv4(data: bytes, offset: int, frame: Frame) -> Packet:
    if len(data) < offset + 20:
        raise DecodeError("short IPv4 header")
    first = data[offset]
    if first >> 4 != 4:
        raise DecodeError("IPv4 version field says {}".format(first >> 4))
    ihl = (first & 0x0F) * 4
    if ihl < 20:
        raise DecodeError("IPv4 header length {} is below the minimum".format(ihl))
    if len(data) < offset + ihl:
        raise DecodeError(
            "IPv4 header claims {} bytes, {} captured".format(ihl, len(data) - offset)
        )
    total = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
    if total == 0:
        # Offloaded captures sometimes write zero here; the captured bytes are the packet.
        total = len(data) - offset
    if total < ihl:
        raise DecodeError("IPv4 total length {} is below the header length".format(total))
    _ident, flags_frag, _ttl, protocol = struct.unpack("!HHBB", data[offset + 4 : offset + 10])
    src = socket.inet_ntoa(data[offset + 12 : offset + 16])
    dst = socket.inet_ntoa(data[offset + 16 : offset + 20])
    fragment_offset = flags_frag & 0x1FFF
    more_fragments = bool(flags_frag & 0x2000)
    end = offset + (total if total <= len(data) - offset else len(data) - offset)
    l4 = data[offset + ihl : end]
    if fragment_offset:
        return Packet(frame, 4, src, dst, "fragment", fragmented=True)
    return _transport(l4, protocol, frame, 4, src, dst, more_fragments)


def _ipv6(data: bytes, offset: int, frame: Frame) -> Packet:
    if len(data) < offset + 40:
        raise DecodeError("short IPv6 header")
    first, payload_length, next_header, _hop = struct.unpack("!IHBB", data[offset : offset + 8])
    if first >> 28 != 6:
        raise DecodeError("IPv6 version field says {}".format(first >> 28))
    src = socket.inet_ntop(socket.AF_INET6, data[offset + 8 : offset + 24])
    dst = socket.inet_ntop(socket.AF_INET6, data[offset + 24 : offset + 40])
    end = offset + 40 + payload_length
    if end > len(data):
        end = len(data)
    position = offset + 40
    fragmented = False
    hops = 0
    while True:
        if next_header in (0, 43, 60, 135, 139, 140):
            if len(data) < position + 2:
                raise DecodeError("short IPv6 extension header")
            next_header, length = data[position], data[position + 1]
            position += (length + 1) * 8
            hops += 1
            if hops > 8:
                raise DecodeError("more than eight IPv6 extension headers")
            continue
        if next_header == 44:
            if len(data) < position + 8:
                raise DecodeError("short IPv6 fragment header")
            next_header, _reserved, frag = struct.unpack("!BBH", data[position : position + 4])
            fragmented = True
            if (frag & 0xFFF8) != 0:
                return Packet(frame, 6, src, dst, "fragment", fragmented=True)
            position += 8
            hops += 1
            if hops > 8:
                raise DecodeError("more than eight IPv6 extension headers")
            continue
        break
    if position > end:
        raise DecodeError("IPv6 extension headers run past the payload")
    return _transport(data[position:end], next_header, frame, 6, src, dst, fragmented)


def _transport(
    l4: bytes,
    protocol: int,
    frame: Frame,
    version: int,
    src: str,
    dst: str,
    fragmented: bool,
) -> Packet:
    if protocol == PROTOCOL_TCP:
        return _tcp(l4, frame, version, src, dst, fragmented)
    if protocol == PROTOCOL_UDP:
        return _udp(l4, frame, version, src, dst, fragmented)
    if protocol == PROTOCOL_ICMP:
        if len(l4) < 4:
            raise DecodeError("short ICMP header")
        return Packet(frame, version, src, dst, "icmp", payload=l4[4:])
    if protocol == PROTOCOL_ICMPV6:
        if len(l4) < 4:
            raise DecodeError("short ICMPv6 header")
        return Packet(frame, version, src, dst, "icmpv6", payload=l4[4:])
    return Packet(frame, version, src, dst, "other", payload=l4, fragmented=fragmented)


def _tcp(l4: bytes, frame: Frame, version: int, src: str, dst: str, fragmented: bool) -> Packet:
    if len(l4) < 20:
        raise DecodeError("short TCP header")
    sport, dport, seq, ack, offset_flags, _window, _sum, _urgent = struct.unpack(
        "!HHIIHHHH", l4[:20]
    )
    header_length = (offset_flags >> 12) * 4
    if header_length < 20:
        raise DecodeError("TCP data offset {} is below the minimum".format(header_length))
    if header_length > len(l4):
        raise DecodeError("TCP header claims {} bytes, {} captured".format(header_length, len(l4)))
    return Packet(
        frame,
        version,
        src,
        dst,
        "tcp",
        sport=sport,
        dport=dport,
        tcp_flags=offset_flags & 0x1FF,
        tcp_seq=seq,
        tcp_ack=ack,
        payload=l4[header_length:],
        fragmented=fragmented,
    )


def _udp(l4: bytes, frame: Frame, version: int, src: str, dst: str, fragmented: bool) -> Packet:
    if len(l4) < 8:
        raise DecodeError("short UDP header")
    sport, dport, length, _sum = struct.unpack("!HHHH", l4[:8])
    if length and length < 8:
        raise DecodeError("UDP length {} is below the header".format(length))
    if length and length > len(l4):
        raise DecodeError(
            "UDP length {} exceeds the {} bytes in the datagram".format(length, len(l4))
        )
    payload = l4[8:length] if length else l4[8:]
    return Packet(
        frame,
        version,
        src,
        dst,
        "udp",
        sport=sport,
        dport=dport,
        payload=payload,
        fragmented=fragmented,
    )


# -- DNS -------------------------------------------------------------------------


def parse_dns(packet: Packet) -> Optional[DnsMessage]:
    """Return the DNS message carried by a packet, or None if it carries none.

    Raises ``DecodeError`` when the packet is on port 53 but the message does not parse,
    so the caller can count it instead of silently dropping it.
    """

    payload = packet.payload
    if not payload:
        return None
    if packet.is_udp:
        if packet.sport != 53 and packet.dport != 53:
            return None
    elif packet.is_tcp:
        if packet.sport != 53 and packet.dport != 53:
            return None
        if len(payload) < 2:
            raise DecodeError("DNS over TCP without its length prefix")
        length = struct.unpack("!H", payload[:2])[0]
        payload = payload[2 : 2 + length]
    else:
        return None
    return decode_dns(payload)


def decode_dns(payload: bytes) -> DnsMessage:
    if len(payload) < 12:
        raise DecodeError("DNS message is shorter than its header")
    qid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", payload[:12])
    position = 12
    questions: List[DnsQuestion] = []
    for _ in range(min(qdcount, 32)):
        name, position = _dns_name(payload, position)
        if position + 4 > len(payload):
            raise DecodeError("DNS question is truncated")
        qtype = struct.unpack("!H", payload[position : position + 2])[0]
        position += 4
        questions.append(DnsQuestion(name, qtype))
    answers: List[Tuple[int, bytes]] = []
    for _ in range(min(ancount, 64)):
        try:
            _name, position = _dns_name(payload, position)
        except DecodeError:
            break
        if position + 10 > len(payload):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", payload[position : position + 10])
        position += 10
        if position + rdlength > len(payload):
            break
        answers.append((rtype, payload[position : position + rdlength]))
        position += rdlength
    return DnsMessage(
        qid=qid,
        is_response=bool(flags & 0x8000),
        rcode=flags & 0x000F,
        questions=tuple(questions),
        truncated=bool(flags & 0x0200),
        answers=tuple(answers),
    )


def _dns_name(payload: bytes, position: int) -> Tuple[str, int]:
    """Decode a name, following compression pointers, and return it with the next offset."""

    labels: List[str] = []
    offset = position
    end: Optional[int] = None
    jumps = 0
    while True:
        if offset >= len(payload):
            raise DecodeError("DNS name runs past the message")
        length = payload[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(payload):
                raise DecodeError("DNS compression pointer is truncated")
            target = ((length & 0x3F) << 8) | payload[offset + 1]
            if end is None:
                end = offset + 2
            if target >= len(payload):
                raise DecodeError("DNS compression pointer points outside the message")
            offset = target
            jumps += 1
            if jumps > 16:
                raise DecodeError("DNS compression pointer loop")
            continue
        if length & 0xC0:
            raise DecodeError("DNS label has an unsupported type 0x{:02x}".format(length))
        offset += 1
        if offset + length > len(payload):
            raise DecodeError("DNS label runs past the message")
        try:
            labels.append(payload[offset : offset + length].decode("ascii"))
        except UnicodeDecodeError:
            labels.append(payload[offset : offset + length].decode("latin-1"))
        offset += length
        if len(labels) > 64:
            raise DecodeError("DNS name has more than 64 labels")
    return ".".join(labels).lower(), (end if end is not None else offset)
