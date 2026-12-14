#!/usr/bin/env python3
"""Generate examples/demo.pcap from code, so the demo is reviewable, not a mystery blob.

The capture tells one small story: an HTTPS download where one segment is retransmitted,
a DNS lookup that fails three different ways, a connection refused on a closed port, and
one ping. Every packet is placed at a fixed time so the rendered output is stable.

    python tools/make_demo.py            # rewrite examples/demo.pcap
    python tools/make_demo.py --check    # fail if the committed file differs
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests import support  # noqa: E402

CLIENT = "10.0.0.5"
SERVER = "10.0.0.53"


def demo() -> List[Tuple[float, bytes]]:
    start = datetime(2026, 12, 14, 9, 15, 0, tzinfo=timezone.utc).timestamp()
    frames: List[Tuple[float, bytes]] = []

    def add(offset: float, data: bytes) -> None:
        frames.append((start + offset, data))

    # TLS session that completes, with one segment sent twice at 250 ms.
    add(0.000, support.tcp_frame(CLIENT, SERVER, 51234, 443, 1000, 0, support.SYN))
    add(0.012, support.tcp_frame(SERVER, CLIENT, 443, 51234, 5000, 1001, support.SYN | support.ACK))
    add(0.024, support.tcp_frame(CLIENT, SERVER, 51234, 443, 1001, 5001, support.ACK))
    add(0.030, support.tcp_frame(CLIENT, SERVER, 51234, 443, 1001, 5001, support.ACK, b"a" * 1400))
    add(0.032, support.tcp_frame(CLIENT, SERVER, 51234, 443, 2401, 5001, support.ACK, b"b" * 1400))
    add(0.040, support.tcp_frame(SERVER, CLIENT, 443, 51234, 5001, 3801, support.ACK, b"c" * 600))
    add(0.250, support.tcp_frame(CLIENT, SERVER, 51234, 443, 1001, 5001, support.ACK, b"a" * 1400))
    add(0.251, support.tcp_frame(CLIENT, SERVER, 51234, 443, 3801, 5601, support.FIN | support.ACK))
    add(0.252, support.tcp_frame(SERVER, CLIENT, 443, 51234, 5601, 3802, support.FIN | support.ACK))

    # DNS: one success, one SERVFAIL, one NXDOMAIN, one query that never gets an answer.
    add(0.300, support.udp_frame(CLIENT, SERVER, 53000, 53, support.dns_query(11, "www.example")))
    add(
        0.302,
        support.udp_frame(
            SERVER,
            CLIENT,
            53,
            53000,
            support.dns_response(11, "www.example", answers=[support.dns_a("93.184.216.34")]),
        ),
    )
    add(0.310, support.udp_frame(CLIENT, SERVER, 53001, 53, support.dns_query(12, "api.internal")))
    add(
        0.313,
        support.udp_frame(
            SERVER, CLIENT, 53, 53001, support.dns_response(12, "api.internal", rcode=2)
        ),
    )
    add(
        0.320,
        support.udp_frame(CLIENT, SERVER, 53002, 53, support.dns_query(13, "missing.internal")),
    )
    add(
        0.322,
        support.udp_frame(
            SERVER, CLIENT, 53, 53002, support.dns_response(13, "missing.internal", rcode=3)
        ),
    )
    add(
        0.330,
        support.udp_frame(CLIENT, SERVER, 53003, 53, support.dns_query(14, "slow.internal")),
    )

    # A closed port answers with a reset.
    add(0.400, support.tcp_frame(CLIENT, SERVER, 51240, 8443, 9000, 0, support.SYN))
    add(0.401, support.tcp_frame(SERVER, CLIENT, 8443, 51240, 0, 9001, support.RST | support.ACK))

    # One ping, answered.
    add(0.500, support.ethernet(support.ipv4(CLIENT, SERVER, 1, support.icmp(8, 0, b"tally" * 4))))
    add(0.501, support.ethernet(support.ipv4(SERVER, CLIENT, 1, support.icmp(0, 0, b"tally" * 4))))

    return frames


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify instead of writing")
    parser.add_argument(
        "--output", default=str(ROOT / "examples" / "demo.pcap"), help="where to write"
    )
    args = parser.parse_args()

    data = support.pcap_file(demo())
    path = Path(args.output)
    if args.check:
        if not path.exists():
            print("{} does not exist; run tools/make_demo.py".format(path))
            return 1
        if path.read_bytes() != data:
            print("{} is out of date; run tools/make_demo.py".format(path))
            return 1
        print("{} is up to date ({} frames)".format(path, len(demo())))
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    print("wrote {} ({} frames, {} bytes)".format(path, len(demo()), len(data)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
