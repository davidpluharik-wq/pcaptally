#!/usr/bin/env python3
"""Compare pcaptally's reading of a capture with Wireshark's.

The corpus is generated, not recorded, so every packet has a known purpose: this capture
contains an exact retransmission, that one contains a partial overlap, this DNS answer is
NXDOMAIN. Wireshark decodes the same bytes independently and the two answers are compared
field by field.

    python scripts/compare_tshark.py            # build the corpus and compare
    python scripts/compare_tshark.py --keep     # leave the captures in ./build/corpus

Exits 1 on any mismatch. A missing tshark is reported, not treated as success.
"""

from __future__ import annotations

import argparse
import ipaddress
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pcaptally import flows, pcap  # noqa: E402
from pcaptally.decode import DecodeError, decode, parse_dns  # noqa: E402
from tests import support  # noqa: E402

TsharkRow = Dict[str, str]


def corpus() -> Dict[str, List[Tuple[float, bytes]]]:
    """Named captures. Each name says what the reader is supposed to find in it."""

    captures: Dict[str, List[Tuple[float, bytes]]] = {}

    # The timing keeps the ambiguous frames clear of Wireshark's 3 ms out-of-order
    # window: 4.2 measures it from the last sequence advance, 4.6 from the last reverse
    # ACK. Pack the exact retransmission and partial overlap closely, and leave more
    # than 3 ms before the late fill, so both dissector versions classify them alike.
    tcp = [
        (0.000, support.tcp_frame(support.A, support.B, 40000, 443, 1000, 0, support.SYN)),
        (
            0.001,
            support.tcp_frame(
                support.B, support.A, 443, 40000, 5000, 1001, support.SYN | support.ACK
            ),
        ),
        (0.002, support.tcp_frame(support.A, support.B, 40000, 443, 1001, 5001, support.ACK)),
        (
            0.003,
            support.tcp_frame(
                support.A, support.B, 40000, 443, 1001, 5001, support.ACK, b"a" * 100
            ),
        ),
        (
            0.0035,
            support.tcp_frame(
                support.B, support.A, 443, 40000, 5001, 1101, support.ACK, b"b" * 200
            ),
        ),
        (
            0.004,
            support.tcp_frame(
                support.A, support.B, 40000, 443, 1001, 5001, support.ACK, b"a" * 100
            ),
        ),
        (
            0.0045,
            support.tcp_frame(
                support.A, support.B, 40000, 443, 1051, 5001, support.ACK, b"c" * 100
            ),
        ),
        (
            0.007,
            support.tcp_frame(support.A, support.B, 40000, 443, 1251, 5001, support.ACK, b"d" * 50),
        ),
        (
            0.0105,
            support.tcp_frame(support.A, support.B, 40000, 443, 1151, 5001, support.ACK, b"e" * 50),
        ),
        (
            0.012,
            support.tcp_frame(
                support.A, support.B, 40000, 443, 1351, 5201, support.RST | support.ACK
            ),
        ),
        (0.013, support.tcp_frame(support.A, support.B, 40001, 80, 7000, 0, support.SYN)),
        (
            0.014,
            support.tcp_frame(
                support.B, support.A, 80, 40001, 9000, 7001, support.SYN | support.ACK
            ),
        ),
        (
            0.015,
            support.tcp_frame(
                support.A, support.B, 40001, 80, 7001, 9001, support.ACK, b"GET / HTTP/1.0\r\n\r\n"
            ),
        ),
        (
            0.016,
            support.tcp_frame(
                support.A, support.B, 40001, 80, 7019, 9001, support.FIN | support.ACK
            ),
        ),
    ]
    captures["tcp-health"] = tcp

    dns = []
    dns += support.dns_exchange(1, "ok.example", start=1.000)
    dns += support.dns_exchange(2, "gone.example", rcode=3, start=1.010)
    dns += support.dns_exchange(3, "broken.example", rcode=2, start=1.020)
    dns += support.dns_exchange(4, "refused.example", rcode=5, start=1.030)
    dns += support.dns_exchange(5, "v6.example", start=1.040)
    dns.append(
        (
            1.050,
            support.udp_frame(
                support.A, support.B, 53000, 53, support.dns_query(6, "slow.example")
            ),
        )
    )
    dns.append(
        (
            1.060,
            support.udp_frame(
                support.A, support.B, 53000, 53, support.dns_query(5, "v6.example", qtype=28)
            ),
        )
    )
    captures["dns"] = dns

    ipv6 = [
        (2.000, support.tcp_frame6(support.A6, support.B6, 41000, 443, 1, 0, support.SYN)),
        (
            2.001,
            support.tcp_frame6(
                support.B6, support.A6, 443, 41000, 100, 2, support.SYN | support.ACK
            ),
        ),
        (
            2.002,
            support.tcp_frame6(support.A6, support.B6, 41000, 443, 2, 101, support.ACK, b"hello"),
        ),
        (
            2.003,
            support.ethernet(
                support.ipv6(
                    support.A6,
                    support.B6,
                    17,
                    support.udp(
                        support.A6, support.B6, 50000, 53, support.dns_query(1, "v6dns.example")
                    ),
                ),
                ethertype=support.ETHERTYPE_IPV6,
            ),
        ),
    ]
    captures["ipv6"] = ipv6

    vlan = [
        (
            3.000,
            support.ethernet(
                support.ipv4(
                    support.A,
                    support.B,
                    6,
                    support.tcp(support.A, support.B, 1, 2, 0, 0, support.SYN),
                ),
                vlans=[10],
            ),
        ),
        (
            3.001,
            support.ethernet(
                support.ipv4(
                    support.A,
                    support.B,
                    17,
                    support.udp(support.A, support.B, 3, 53, support.dns_query(1, "tag.example")),
                ),
                vlans=[10, 20],
            ),
        ),
    ]
    captures["vlan"] = vlan

    mixed = [
        (
            4.000,
            support.ethernet(support.ipv4(support.A, support.B, 1, support.icmp(8, 0, b"x" * 16))),
        ),
        (
            4.001,
            support.ethernet(support.ipv4(support.B, support.A, 1, support.icmp(0, 0, b"x" * 16))),
        ),
        (
            4.002,
            support.ethernet(support.ipv4(support.A, support.B, 47, b"unknown")),
        ),
        (4.003, b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x06" + b"\0" * 28),
        (4.004, b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00" + b"\x45\0\0"),
        (
            4.005,
            support.ethernet(
                support.ipv4(
                    support.A, support.B, 17, support.udp(support.A, support.B, 999, 998, b"zz")
                )
            ),
        ),
    ]
    captures["mixed"] = mixed

    return captures


def tshark_rows(
    tshark: str, path: Path, fields: Sequence[str], display_filter: Optional[str] = None
) -> List[TsharkRow]:
    command = [
        tshark,
        "-r",
        str(path),
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=f",
        "-E",
        "quote=n",
    ]
    if display_filter:
        command += ["-Y", display_filter]
    for field in fields:
        command += ["-e", field]
    proc = subprocess.run(command, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit("tshark failed on {}:\n{}".format(path.name, proc.stderr.strip()))
    rows = []
    for line in proc.stdout.splitlines():
        values = line.split("\t")
        values += [""] * (len(fields) - len(values))
        rows.append(dict(zip(fields, values)))
    return rows


def endpoint_key(address: str, port: Optional[int]) -> Tuple[int, bytes, int]:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return (0, address.encode(), -1 if port is None else port)
    return (parsed.version, parsed.packed, -1 if port is None else port)


def endpoint_text(address: str, port: Optional[int]) -> str:
    if port is None:
        return address
    return "{}:{}".format(address, port)


class Comparison:
    def __init__(self) -> None:
        self.comparisons = 0
        self.mismatches: List[str] = []

    def check(self, condition: bool, message: str) -> None:
        self.comparisons += 1
        if not condition:
            self.mismatches.append(message)


def compare_capture(tshark: str, path: Path, result: Comparison) -> None:
    fields = [
        "frame.number",
        "frame.len",
        "ip.version",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "tcp.srcport",
        "tcp.dstport",
        "tcp.flags",
        "tcp.seq_raw",
        "tcp.len",
        "udp.srcport",
        "udp.dstport",
    ]
    rows = tshark_rows(tshark, path, fields)

    packets = []
    with pcap.open_capture(path) as reader:
        for frame in reader:
            try:
                packet = decode(frame)
            except DecodeError:
                packet = None
            packets.append((frame, packet))

    result.check(
        len(rows) == len(packets),
        "{}: tshark saw {} frames, pcaptally {}".format(path.name, len(rows), len(packets)),
    )
    for row, (frame, packet) in zip(rows, packets):
        number = row["frame.number"] or str(frame.number)
        if row["ip.version"]:
            result.check(
                int(row["frame.len"]) == frame.original,
                "{} frame {}: frame.len {} != {}".format(
                    path.name, number, row["frame.len"], frame.original
                ),
            )
            if packet is None:
                # A frame cut inside its IP header is a decode failure here and an
                # IP packet with no fields in Wireshark; check that the cut is real.
                minimum = 20 if row["ip.version"] == "4" else 40
                head = 14 if frame.linktype in (1, 113) else 0
                result.check(
                    frame.captured < head + minimum,
                    "{} frame {}: decode failed on a frame that is long enough".format(
                        path.name, number
                    ),
                )
                continue
            result.check(
                int(row["ip.version"]) == packet.version,
                "{} frame {}: version".format(path.name, number),
            )
            src = row["ip.src"] or row["ipv6.src"]
            dst = row["ip.dst"] or row["ipv6.dst"]
            result.check(
                src == packet.src and dst == packet.dst,
                "{} frame {}: addresses {} -> {}, pcaptally {} -> {}".format(
                    path.name, number, src, dst, packet.src, packet.dst
                ),
            )
            if row["tcp.srcport"]:
                result.check(
                    packet.is_tcp,
                    "{} frame {}: tshark says TCP, pcaptally {}".format(
                        path.name, number, packet.protocol
                    ),
                )
                if packet.is_tcp:
                    result.check(
                        int(row["tcp.srcport"]) == packet.sport,
                        "{} frame {}: tcp source port".format(path.name, number),
                    )
                    result.check(
                        int(row["tcp.dstport"]) == packet.dport,
                        "{} frame {}: tcp destination port".format(path.name, number),
                    )
                    result.check(
                        int(row["tcp.flags"], 16) == packet.tcp_flags,
                        "{} frame {}: tcp flags {} != {}".format(
                            path.name, number, int(row["tcp.flags"], 16), packet.tcp_flags
                        ),
                    )
                    result.check(
                        int(row["tcp.seq_raw"]) == packet.tcp_seq,
                        "{} frame {}: tcp sequence {} != {}".format(
                            path.name, number, row["tcp.seq_raw"], packet.tcp_seq
                        ),
                    )
                    result.check(
                        int(row["tcp.len"] or 0) == packet.payload_length,
                        "{} frame {}: tcp payload {} != {}".format(
                            path.name, number, row["tcp.len"], packet.payload_length
                        ),
                    )
            elif row["udp.srcport"]:
                result.check(
                    packet.is_udp,
                    "{} frame {}: tshark says UDP, pcaptally {}".format(
                        path.name, number, packet.protocol
                    ),
                )
                if packet.is_udp:
                    result.check(
                        int(row["udp.srcport"]) == packet.sport,
                        "{} frame {}: udp source port".format(path.name, number),
                    )
                    result.check(
                        int(row["udp.dstport"]) == packet.dport,
                        "{} frame {}: udp destination port".format(path.name, number),
                    )

    # Retransmission flags must agree frame by frame, not just in total.
    retransmitted = {
        int(row["frame.number"])
        for row in tshark_rows(tshark, path, ["frame.number"], "tcp.analysis.retransmission")
        if row["frame.number"]
    }
    ours = set()
    # The classifier is replayed over the capture in order so a mismatch names the frame.
    tracks: Dict[
        Tuple[Tuple[int, bytes, int], Tuple[int, bytes, int], Tuple[int, bytes, int]],
        flows.Direction,
    ] = {}
    for frame, packet in packets:
        if packet is None or not packet.is_tcp or not packet.payload:
            continue
        first = endpoint_key(packet.src, packet.sport)
        second = endpoint_key(packet.dst, packet.dport)
        # One tracker per direction: a sequence number from the other side of the
        # conversation means nothing here.
        key = (min(first, second), max(first, second), first)
        track = tracks.setdefault(key, flows.Direction())
        verdict = track.classify(packet.tcp_seq, len(packet.payload))
        if verdict == "retransmission":
            ours.add(frame.number)
        track.cover(packet.tcp_seq, packet.tcp_seq + len(packet.payload))
    result.check(
        retransmitted == ours,
        "{}: retransmitted frames differ: tshark {} vs pcaptally {}".format(
            path.name, sorted(retransmitted), sorted(ours)
        ),
    )

    # DNS records, one per frame that carries a message.
    dns_rows = tshark_rows(
        tshark,
        path,
        [
            "frame.number",
            "dns.id",
            "dns.qry.name",
            "dns.flags.response",
            "dns.flags.rcode",
            "dns.qry.type",
        ],
        "dns",
    )
    theirs = {
        (
            int(row["dns.id"], 0),
            row["dns.qry.name"].lower(),
            # Wireshark prints a boolean field as "True"/"False"; older builds print 1/0.
            row["dns.flags.response"] in ("True", "1"),
            int(row["dns.flags.rcode"] or 0),
            int(row["dns.qry.type"] or 0),
        )
        for row in dns_rows
        if row["dns.id"]
    }
    ours_dns = set()
    for _frame, packet in packets:
        if packet is None:
            continue
        try:
            message = parse_dns(packet)
        except DecodeError:
            continue
        if message is None or not message.questions:
            continue
        ours_dns.add((message.qid, message.name, message.is_response, message.rcode, message.qtype))
    result.check(
        theirs == ours_dns,
        "{}: DNS records differ:\n  tshark {}\n  ours   {}".format(
            path.name, sorted(theirs), sorted(ours_dns)
        ),
    )

    # Conversation totals, both directions together, derived from tshark's fields.
    theirs_totals: Dict[Tuple[object, object], List[int]] = defaultdict(lambda: [0, 0])
    for row in rows:
        if not row["ip.version"]:
            continue
        sport = (
            int(row["tcp.srcport"] or row["udp.srcport"] or 0)
            if (row["tcp.srcport"] or row["udp.srcport"])
            else None
        )
        dport = (
            int(row["tcp.dstport"] or row["udp.dstport"] or 0)
            if (row["tcp.dstport"] or row["udp.dstport"])
            else None
        )
        if sport is None:
            continue
        src = row["ip.src"] or row["ipv6.src"]
        dst = row["ip.dst"] or row["ipv6.dst"]
        a = endpoint_key(src, sport)
        b = endpoint_key(dst, dport)
        canonical = (min(a, b), max(a, b))
        totals = theirs_totals[canonical]  # type: ignore[index]
        totals[0] += 1
        totals[1] += int(row["frame.len"])

    summary = flows.Tally()
    with pcap.open_capture(path) as reader:
        for frame in reader:
            summary.add_frame(frame)
    result_summary = summary.summary()
    ours_totals = {}
    for conversation in result_summary.transport_conversations:
        a = endpoint_key(conversation.a.address, conversation.a.port)
        b = endpoint_key(conversation.b.address, conversation.b.port)
        ours_totals[(min(a, b), max(a, b))] = [conversation.frames, conversation.bytes]
    result.check(
        dict(theirs_totals) == ours_totals,
        "{}: conversation totals differ ({} vs {})".format(
            path.name, len(theirs_totals), len(ours_totals)
        ),
    )
    for key, value in theirs_totals.items():
        mine = ours_totals.get(key)
        if mine is not None and mine != list(value):
            result.check(
                False,
                "{}: conversation {} frames/bytes {} != {}".format(path.name, key, value, mine),
            )
    result.check(
        result_summary.bytes == sum(int(row["frame.len"]) for row in rows),
        "{}: total bytes differ".format(path.name),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tshark", default="tshark", help="path to tshark")
    parser.add_argument("--keep", action="store_true", help="keep the generated corpus")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    if not shutil.which(args.tshark):
        print("tshark not found: install Wireshark's CLI to run the differential check")
        return 2

    directory = Path(tempfile.mkdtemp(prefix="pcaptally-corpus-"))
    if args.keep:
        directory = ROOT / "build" / "corpus"
        directory.mkdir(parents=True, exist_ok=True)

    captures = corpus()
    result = Comparison()
    print(
        "tshark  {}".format(
            subprocess.run(
                [args.tshark, "--version"], capture_output=True, text=True
            ).stdout.splitlines()[0]
        )
    )
    try:
        for name, frames in captures.items():
            path = directory / "{}.pcap".format(name)
            path.write_bytes(support.pcap_file(frames))
            compare_capture(args.tshark, path, result)

            pcapng_path = directory / "{}.pcapng".format(name)
            pcapng_path.write_bytes(support.pcapng_file(frames))
            compare_capture(args.tshark, pcapng_path, result)
            print("  {:<12} pcap and pcapng compared".format(name))

        if shutil.which("editcap"):
            for name in ("tcp-health", "dns", "vlan"):
                source = directory / "{}.pcap".format(name)
                converted = directory / "{}-wireshark.pcapng".format(name)
                subprocess.run(
                    ["editcap", "-F", "pcapng", str(source), str(converted)],
                    check=True,
                    capture_output=True,
                )
                compare_capture(args.tshark, converted, result)
            print("  editcap      Wireshark-written pcapng compared")
    finally:
        if not args.keep:
            shutil.rmtree(directory, ignore_errors=True)

    print("\n{} comparisons, {} mismatched".format(result.comparisons, len(result.mismatches)))
    for message in result.mismatches[:25]:
        print("  " + message)
    if result.mismatches:
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
