"""Build packets and captures byte by byte.

Every fixture in the suite comes from here, so the expected numbers in the tests are known
before the code under test sees the file. Nothing depends on a capture file that someone
once recorded and cannot explain.
"""

from __future__ import annotations

import socket
import struct
from typing import Iterable, List, Optional, Sequence, Tuple

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8

A = "192.0.2.10"
B = "198.51.100.20"
A6 = "2001:db8::10"
B6 = "2001:db8::20"


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ethernet(payload: bytes, ethertype: int = ETHERTYPE_IPV4, vlans: Sequence[int] = ()) -> bytes:
    """Frame with optional 802.1Q tags; each tag is a VLAN id."""

    header = b"\xaa" * 6 + b"\xbb" * 6
    for vlan in vlans:
        header += struct.pack("!H", ETHERTYPE_VLAN) + struct.pack("!H", vlan & 0x0FFF)
    header += struct.pack("!H", ethertype)
    return header + payload


def ipv4(
    src: str,
    dst: str,
    protocol: int,
    payload: bytes,
    ident: int = 0,
    flags: int = 0,
    fragment_offset: int = 0,
    ttl: int = 64,
    total_length: Optional[int] = None,
) -> bytes:
    total = 20 + len(payload) if total_length is None else total_length
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total,
        ident,
        (flags << 13) | fragment_offset,
        ttl,
        protocol,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def ipv6(
    src: str,
    dst: str,
    next_header: int,
    payload: bytes,
    hop_limit: int = 64,
    payload_length: Optional[int] = None,
) -> bytes:
    length = len(payload) if payload_length is None else payload_length
    return (
        struct.pack("!IHBB", 6 << 28, length, next_header, hop_limit)
        + socket.inet_pton(socket.AF_INET6, src)
        + socket.inet_pton(socket.AF_INET6, dst)
        + payload
    )


SYN = 0x02
ACK = 0x10
FIN = 0x01
RST = 0x04
PSH = 0x08


def tcp(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    window: int = 64240,
    options: bytes = b"",
) -> bytes:
    offset = (20 + len(options)) // 4
    header = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        offset << 4,
        flags,
        window,
        0,
        0,
    )
    segment = header + options + payload
    family = socket.AF_INET6 if ":" in src else socket.AF_INET
    pseudo = (
        socket.inet_pton(family, src)
        + socket.inet_pton(family, dst)
        + struct.pack("!BBH", 0, 6, len(segment))
    )
    value = checksum(pseudo + segment)
    return segment[:16] + struct.pack("!H", value) + segment[18:]


def udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    family = socket.AF_INET6 if ":" in src else socket.AF_INET
    pseudo = (
        socket.inet_pton(family, src)
        + socket.inet_pton(family, dst)
        + struct.pack("!BBH", 0, 17, length)
    )
    value = checksum(pseudo + header + payload) or 0xFFFF
    return header[:6] + struct.pack("!H", value) + payload


def icmp(icmp_type: int, code: int, payload: bytes = b"") -> bytes:
    body = struct.pack("!BBH", icmp_type, code, 0) + payload
    value = checksum(body)
    return body[:2] + struct.pack("!H", value) + body[4:]


def _name_wire(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def dns_message(
    qid: int,
    name: str,
    qtype: int = 1,
    response: bool = False,
    rcode: int = 0,
    answers: Iterable[Tuple[int, bytes]] = (),
    flags: int = 0,
) -> bytes:
    answers = list(answers)
    header = struct.pack(
        "!HHHHHH",
        qid,
        (0x8000 if response else 0) | 0x0100 | flags | rcode,
        1,
        len(answers),
        0,
        0,
    )
    question = _name_wire(name) + struct.pack("!HH", qtype, 1)
    records = b""
    for rtype, rdata in answers:
        records += b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, 60, len(rdata)) + rdata
    return header + question + records


def dns_query(qid: int, name: str, qtype: int = 1) -> bytes:
    return dns_message(qid, name, qtype=qtype)


def dns_response(
    qid: int, name: str, rcode: int = 0, qtype: int = 1, answers: Iterable[Tuple[int, bytes]] = ()
) -> bytes:
    return dns_message(qid, name, qtype=qtype, response=True, rcode=rcode, answers=answers)


def dns_a(address: str) -> Tuple[int, bytes]:
    return 1, socket.inet_aton(address)


def dns_aaaa(address: str) -> Tuple[int, bytes]:
    return 28, socket.inet_pton(socket.AF_INET6, address)


def udp_dns(src: str, dst: str, sport: int, payload: bytes) -> bytes:
    return ipv4(src, dst, 17, udp(src, dst, sport, 53, payload))


def pcap_file(
    frames: Sequence[Tuple[float, bytes]],
    linktype: int = 1,
    nanosecond: bool = False,
    endian: str = "<",
    snaplen: int = 65535,
) -> bytes:
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    out = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype)
    scale = 1_000_000_000 if nanosecond else 1_000_000
    for timestamp, data in frames:
        seconds = int(timestamp)
        fraction = int(round((timestamp - seconds) * scale))
        out += struct.pack(endian + "IIII", seconds, fraction, len(data), len(data)) + data
    return out


def _block(block_type: int, body: bytes, endian: str = "<") -> bytes:
    padded = body + b"\0" * ((4 - len(body) % 4) % 4)
    length = 12 + len(padded)
    return (
        struct.pack(endian + "II", block_type, length) + padded + struct.pack(endian + "I", length)
    )


def pcapng_file(
    frames: Sequence[Tuple[float, bytes]],
    linktype: int = 1,
    resolution: int = 1_000_000,
    endian: str = "<",
    snaplen: int = 65535,
) -> bytes:
    """Section, one interface, then enhanced packet blocks.

    The interface option if_tsresol is written whenever the resolution is not the default
    microsecond one, so the reader's option parsing is exercised by real data.
    """

    shb = struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    out = _block(0x0A0D0D0A, shb, endian)
    options = b""
    if resolution != 1_000_000:
        exponent = 0
        value = 1
        while value < resolution:
            value *= 10
            exponent += 1
        if value != resolution:
            raise ValueError("resolution must be a power of ten for this helper")
        options = struct.pack(endian + "HH", 9, 1) + bytes([exponent]) + b"\0\0\0"
    idb = (
        struct.pack(endian + "HHI", linktype, 0, snaplen)
        + options
        + struct.pack(endian + "HH", 0, 0)
    )
    out += _block(1, idb, endian)
    for timestamp, data in frames:
        ticks = int(round(timestamp * resolution)) & 0xFFFFFFFFFFFFFFFF
        body = (
            struct.pack(endian + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data))
            + data
        )
        out += _block(6, body, endian)
    return out


def tcp_frame(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
) -> bytes:
    return ethernet(ipv4(src, dst, 6, tcp(src, dst, sport, dport, seq, ack, flags, payload)))


def tcp_frame6(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
) -> bytes:
    return ethernet(
        ipv6(src, dst, 6, tcp(src, dst, sport, dport, seq, ack, flags, payload)),
        ethertype=ETHERTYPE_IPV6,
    )


def udp_frame(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    return ethernet(ipv4(src, dst, 17, udp(src, dst, sport, dport, payload)))


def handshake(
    client: str = A,
    server: str = B,
    sport: int = 40000,
    dport: int = 443,
    client_seq: int = 1000,
    server_seq: int = 5000,
) -> List[Tuple[float, bytes]]:
    """Three-way handshake with matching sequence numbers, at 1 ms intervals."""

    return [
        (0.000, tcp_frame(client, server, sport, dport, client_seq, 0, SYN)),
        (0.001, tcp_frame(server, client, dport, sport, server_seq, client_seq + 1, SYN | ACK)),
        (0.002, tcp_frame(client, server, sport, dport, client_seq + 1, server_seq + 1, ACK)),
    ]


def dns_exchange(
    qid: int, name: str, rcode: int = 0, sport: int = 53000, start: float = 0.000
) -> List[Tuple[float, bytes]]:
    question = dns_query(qid, name)
    answer = dns_response(qid, name, rcode=rcode)
    return [
        (start, udp_frame(A, B, sport, 53, question)),
        (start + 0.002, udp_frame(B, A, 53, sport, answer)),
    ]


def loopback_null(payload: bytes, ipv6: bool = False) -> bytes:
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    return struct.pack("<I", family) + payload
