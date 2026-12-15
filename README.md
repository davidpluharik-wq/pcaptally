# pcaptally

[![CI](https://github.com/davidpluharik-wq/pcaptally/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/pcaptally/actions/workflows/ci.yml)

Summarize a packet capture on a machine that has Python and nothing else: which
conversations moved the most bytes, how much TCP was retransmitted or reset, and which DNS
lookups failed. No libpcap, no tshark, no root, no network.

```console
$ pcaptally examples/demo.pcap
pcaptally 0.1.0  capture summary
files   examples/demo.pcap
format  pcap, 1 interface: EN10MB
window  2026-12-14T09:15:00.000Z -> 2026-12-14T09:15:00.501Z  (0.501 s)
traffic 20 frames, 5.9 KiB on the wire
        IPv4 20, IPv6 0; non-IP 0, undecoded 0, truncated 0

protocols
proto  frames    bytes
tcp        11  5.3 KiB
udp         7    527 B
icmp        2    116 B

tcp health
  segments              11
  connections            2
  data segments          4
  retransmissions        1   25.0% of data segments
  out of order           0
  resets                 1   9.1% of segments

dns health
  queries                4
  responses              3
  errors                 2   66.7% of responses
    SERVFAIL            1
    NXDOMAIN            1
  unanswered             1   25.0% of queries
  median response      2.0 ms  (3 matched)

conversations by bytes
proto  a               b               frames    bytes  retx  rst
tcp    10.0.0.5:51234  10.0.0.53:443        9  5.2 KiB     1    0
udp    10.0.0.5:53000  10.0.0.53:53         2    158 B     0    0
udp    10.0.0.5:53002  10.0.0.53:53         2    152 B     0    0
udp    10.0.0.5:53001  10.0.0.53:53         2    144 B     0    0
tcp    10.0.0.5:51240  10.0.0.53:8443       2    108 B     0    1
udp    10.0.0.5:53003  10.0.0.53:53         1     73 B     0    0

top talkers
host         bytes  frames
10.0.0.5   5.9 KiB      20
10.0.0.53  5.9 KiB      20
```

## The problem

`tshark` is the right tool for looking at packets, and it is a heavy dependency to put in
a CI image, a minimal container, or a jump host where you are allowed to read a capture
but not to install Wireshark. The questions people actually ask about a capture are
coarse, too: what talked, how much, was anything retransmitted, did name resolution work.
Answering those should take one command and one pass over the file.

pcaptally reads the capture format directly and reports those numbers. It is a summary
tool, not a protocol dissector: it does not replace `tshark -V`, and it does not pretend to.

## What it answers

- **Who talked and how much.** Conversations by 5-tuple, hosts by bytes, IPv4 and IPv6
  kept apart, with per-direction frame and byte counts.
- **Was the path healthy.** TCP connections, data segments, retransmissions, out-of-order
  segments, and resets, with each rate shown next to its denominator.
- **Did DNS work.** Queries, responses, failure codes by name (`NXDOMAIN`, `SERVFAIL`,
  `REFUSED`), queries that never got an answer inside the capture, and the median response
  time for matched pairs.
- **Is the capture itself usable.** Truncated frames (snap length too small), frames that
  are not IP, header defects, and the interface list from pcapng.

## Install

```console
python -m pip install .
pcaptally --version
```

Or from a clone, with `pipx install .` if you prefer an isolated entry point. Python 3.9
or newer, standard library only; the wheel has no dependencies.

## Quick start

Run it against a capture; the command name is optional:

```console
$ pcaptally examples/demo.pcap --max-dns-error-ratio 10 >/dev/null
pcaptally: DNS errors 66.7% exceed the 10.0% limit
```

`--json` prints the same numbers in a stable schema for a dashboard or a test assertion.
`--top N` limits the conversation and host tables, and `--top 0` prints all of them.

## Reading the numbers

| Number | What it counts |
| --- | --- |
| bytes | On-wire frame length from the capture header, both directions, the same figure Wireshark shows in its conversation view. A frame cut by the snap length still counts its original length. |
| payload | TCP or UDP bytes after the transport header. |
| connections | SYNs without ACK: connection attempts, whether or not they completed. |
| retransmissions | Data segments that end at or below the highest sequence end already seen in their direction. This is Wireshark's rule, including its quirk: a late segment below the mark counts here even if its bytes are new. |
| out of order | Segments that start below that mark and extend past it. |
| resets | Segments with RST, over all TCP segments. |
| DNS errors | Responses with an rcode other than 0, over responses. |
| unanswered | Queries with no matching response (same id, name, type, client address and port) anywhere later in the capture. |

Two conventions are deliberate. Percentages always follow their denominator
(`1  25.0% of data segments`), so a ratio cannot be read without knowing what it is a ratio
of. And frames that fail to decode are counted under "decode problems" rather than
silently dropped, because a summary that hides damaged packets is worse than one that has
none.

## Filtering and CI

`pcaptally flows` lists conversations only:

```console
$ pcaptally flows examples/demo.pcap --port 443
pcaptally 0.1.0  flows
port    443
flows   1

proto  a               b              frames    bytes  payload  duration  retx  rst
tcp    10.0.0.5:51234  10.0.0.53:443       9  5.2 KiB  4.7 KiB   0.252 s     1    0
```

The threshold flags make a capture part of a test suite. They exit 1 when a rate is above
the limit, and print which limit was crossed:

```console
$ pcaptally examples/demo.pcap --max-dns-error-ratio 10 >/dev/null
pcaptally: DNS errors 66.7% exceed the 10.0% limit
```

Available limits: `--max-retransmit-ratio`, `--max-rst-ratio`, `--max-dns-error-ratio`,
each a percentage of its denominator. A limit that has no packets to measure is not a
failure.

## Capture formats

- Classic pcap in either byte order, with microsecond or nanosecond timestamps.
- pcapng: multiple sections in either byte order, multiple interfaces, enhanced packet
  blocks, simple packet blocks, the obsolete packet block, and the `if_tsresol` and
  `if_tsoffset` interface options.
- Link layers: Ethernet including 802.1Q and QinQ tags, Linux cooked capture v1 and v2,
  BSD loopback, and raw IP.
- IPv4 and IPv6, including extension-header chains and fragments. Fragments are counted
  but not reassembled, so a DNS message split across fragments is not decoded.

## What it deliberately does not do

- No BPF filter language. Use `editcap` or `tshark` to cut a capture down first.
- No TCP stream reassembly, no TLS decryption, no HTTP or DNS-over-HTTPS parsing. It
  counts and classifies packets; it does not reconstruct application data.
- No checksum verification. Offloaded captures routinely carry checksums the sending host
  had not filled in yet, so a checksum failure would say more about the capture point than
  about the traffic.
- One capture per run. Rotated files should be joined with `mergecap` first, so frame
  numbering and the time window stay unambiguous.
- A simple packet block carries no timestamp. Those frames are placed at epoch zero, which
  shows up in the window; the alternative would be inventing a time.

## Verification

The unit suite builds every capture it reads, byte by byte, so the expected numbers are
known before the code sees the file. That catches mistakes in the implementation, not
mistakes in the author's understanding of pcap.

For the second kind, `scripts/compare_tshark.py` builds a corpus of captures that each
contain a named situation — an exact retransmission, a partial overlap, an out-of-order
fill, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, an unanswered query, IPv6, VLAN tags, a damaged
frame — and compares pcaptally with Wireshark on the same bytes:

```
804 comparisons, 0 mismatched
```

Checked field by field: frame length, IP version and addresses, TCP and UDP ports, TCP
flags, sequence number and payload length, the exact set of frames Wireshark marks as
retransmissions, every DNS id/name/response/rcode tuple, and per-conversation frame and
byte totals. The corpus is read as pcap, as pcapng written by this project, and as pcapng
written by `editcap`, so both readers and both writers are in the comparison. The
generated timings keep the ambiguous frames away from Wireshark's 3 ms out-of-order
window, because Wireshark 4.2 and 4.6 measure that window from different events.

## Development

```console
python -m unittest discover -s tests -t .   # 97 tests
python scripts/compare_tshark.py            # differential check against tshark
python scripts/check_readme.py              # README output drift
python tools/make_demo.py --check           # examples/demo.pcap is reproducible
ruff check . && ruff format --check .
```

The package targets Python 3.9; CI runs 3.9, 3.11, 3.13 and 3.14, and `tests/test_compat.py`
parses every module with the 3.9 grammar so a newer development interpreter cannot drift
past the floor unnoticed.

## License

MIT. See [LICENSE](LICENSE).
