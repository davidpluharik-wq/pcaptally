# Changelog

## 0.1.0 - 2026-12-14

First release.

- Read classic pcap in both byte orders with microsecond or nanosecond timestamps, and
  pcapng with multiple sections in either byte order, multiple interfaces, enhanced,
  simple and obsolete packet blocks, and the `if_tsresol` and `if_tsoffset` options.
- Decode Ethernet with 802.1Q and QinQ tags, Linux cooked capture v1 and v2, BSD loopback
  and raw IP; IPv4 and IPv6 with extension-header chains and fragments; TCP, UDP, ICMP
  and ICMPv6; DNS including compression pointers, over UDP and over TCP.
- Tally conversations by 5-tuple with per-direction frame and byte counts, IP
  conversations, hosts, and protocol totals. Bytes are on-wire frame lengths, the same
  figure Wireshark shows in its conversation view.
- Classify TCP payload segments as retransmissions and out-of-order segments using
  Wireshark's rule: a segment ending at or below the highest sequence end already seen in
  its direction is a retransmission; one starting below that mark and extending past it is
  out of order.
- Match DNS queries to responses by id, name, type, client address and port; report
  rcodes by name, error and unanswered rates with their denominators, and the median
  matched response time.
- Count truncated frames, non-IP frames and header defects instead of dropping them, and
  name each defect in the report.
- `summarize` (the default command) and `flows`, `--json`, `--top`, `--host`, `--port`, and
  threshold flags `--max-retransmit-ratio`, `--max-rst-ratio`, `--max-dns-error-ratio`
  that exit 1 when a rate is above its limit.
- Verified against Wireshark by `scripts/compare_tshark.py`: 804 comparisons over pcap,
  generated pcapng and `editcap`-written pcapng, 0 mismatched.
- `examples/demo.pcap` generated from code by `tools/make_demo.py --check`; README output
  guarded by `scripts/check_readme.py`.
