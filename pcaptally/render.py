"""Render a summary as aligned text or as stable JSON.

Numbers are on-wire bytes, matching what Wireshark reports in its conversation view, and
every percentage prints its denominator next to it (``resets 2 20.0% of segments``) so a
rate cannot be read without knowing what it is a rate of.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Sequence

from . import __version__
from .flows import RCODE_NAMES, Conversation, Summary
from .pcap import CaptureInfo

__all__ = ["human_bytes", "render_flows", "render_summary", "summary_json"]


class Style:
    """Bold section titles on a terminal, plain everywhere else."""

    def __init__(self, enabled: bool = False) -> None:
        self.enabled = enabled

    def title(self, text: str) -> str:
        return "\033[1m{}\033[0m".format(text) if self.enabled else text


def human_bytes(value: int) -> str:
    if value < 1024:
        return "{} B".format(value)
    amount = float(value)
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        amount /= 1024.0
        if amount < 1024 or unit == "TiB":
            return "{:.1f} {}".format(amount, unit)
    return "{} B".format(value)


def percent(part: int, whole: int) -> str:
    if whole == 0:
        return "n/a"
    return "{:.1f}%".format(100.0 * part / whole)


def timestamp(value: Optional[float]) -> str:
    if value is None:
        return "unknown"
    moment = datetime.fromtimestamp(value, timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def table(
    headers: Sequence[str], rows: Sequence[Sequence[str]], numeric: Sequence[int]
) -> List[str]:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    lines = []
    header_line = "  ".join(
        header.ljust(widths[index]) if index not in numeric else header.rjust(widths[index])
        for index, header in enumerate(headers)
    )
    lines.append(header_line.rstrip())
    for row in rows:
        line = "  ".join(
            cell.ljust(widths[index]) if index not in numeric else cell.rjust(widths[index])
            for index, cell in enumerate(row)
        )
        lines.append(line.rstrip())
    return lines


def render_summary(
    summary: Summary,
    info: CaptureInfo,
    files: Sequence[str],
    top: int = 20,
    style: Optional[Style] = None,
) -> str:
    style = style or Style()
    lines: List[str] = []
    lines.append("pcaptally {}  capture summary".format(__version__))
    lines.append("files   {}".format(", ".join(files)))
    if len(info.interfaces) <= 1:
        interfaces = ", ".join(interface.linktype_name for interface in info.interfaces) or "none"
        described = "1 interface: {}".format(interfaces) if info.interfaces else "no interfaces"
    else:
        described = "{} interfaces: {}".format(
            len(info.interfaces),
            ", ".join(
                "{}#{}".format(interface.linktype_name, interface.id)
                for interface in info.interfaces
            ),
        )
    lines.append("format  {}, {}".format(info.format, described))
    lines.append(
        "window  {} -> {}  ({:.3f} s)".format(
            timestamp(summary.first_ts), timestamp(summary.last_ts), summary.duration
        )
    )
    lines.append(
        "traffic {} frames, {} on the wire".format(summary.frames, human_bytes(summary.bytes))
    )
    undecoded = sum(summary.errors.values()) - summary.non_ip_frames
    lines.append(
        "        IPv4 {}, IPv6 {}; non-IP {}, undecoded {}, truncated {}".format(
            summary.versions.get(4, 0),
            summary.versions.get(6, 0),
            summary.non_ip_frames,
            undecoded,
            summary.truncated_frames,
        )
    )

    lines.append("")
    lines.append(style.title("protocols"))
    if summary.protocols:
        rows = [
            (name, str(counts[0]), human_bytes(counts[1]))
            for name, counts in sorted(
                summary.protocols.items(), key=lambda item: (-item[1][0], item[0])
            )
        ]
        lines.extend(table(("proto", "frames", "bytes"), rows, numeric=(1, 2)))
    else:
        lines.append("  no IP packets")

    lines.append("")
    lines.append(style.title("tcp health"))
    if summary.tcp.packets:
        lines.append("  segments        {:>8}".format(summary.tcp.packets))
        lines.append("  connections     {:>8}".format(summary.tcp.connections))
        lines.append("  data segments   {:>8}".format(summary.tcp.data_segments))
        lines.append(
            "  retransmissions {:>8}   {} of data segments".format(
                summary.tcp.retransmissions,
                percent(summary.tcp.retransmissions, summary.tcp.data_segments),
            )
        )
        lines.append("  out of order    {:>8}".format(summary.tcp.out_of_order))
        lines.append(
            "  resets          {:>8}   {} of segments".format(
                summary.tcp.resets, percent(summary.tcp.resets, summary.tcp.packets)
            )
        )
    else:
        lines.append("  no TCP segments")

    lines.append("")
    lines.append(style.title("dns health"))
    if summary.dns.queries or summary.dns.responses:
        lines.append("  queries         {:>8}".format(summary.dns.queries))
        lines.append("  responses       {:>8}".format(summary.dns.responses))
        lines.append(
            "  errors          {:>8}   {} of responses".format(
                summary.dns.errors, percent(summary.dns.errors, summary.dns.responses)
            )
        )
        for code, count in sorted(summary.dns.by_rcode.items()):
            if code:
                lines.append(
                    "    {:<12} {:>8}".format(RCODE_NAMES.get(code, "RCODE_{}".format(code)), count)
                )
        lines.append(
            "  unanswered      {:>8}   {} of queries".format(
                summary.dns.unanswered, percent(summary.dns.unanswered, summary.dns.queries)
            )
        )
        if summary.dns.truncated:
            lines.append("  truncated       {:>8}".format(summary.dns.truncated))
        median = summary.dns.median_response_ms()
        if median is not None:
            lines.append(
                "  median response {:>8.1f} ms  ({} matched)".format(median, summary.dns.matched)
            )
    else:
        lines.append("  no DNS traffic")

    limit = top if top > 0 else len(summary.transport_conversations)
    conversations = summary.transport_conversations[:limit]
    lines.append("")
    lines.append(style.title("conversations by bytes"))
    if conversations:
        rows = [
            (
                conversation.protocol,
                str(conversation.a),
                str(conversation.b),
                str(conversation.frames),
                human_bytes(conversation.bytes),
                str(conversation.retransmissions),
                str(conversation.resets),
            )
            for conversation in conversations
        ]
        lines.extend(
            table(
                ("proto", "a", "b", "frames", "bytes", "retx", "rst"),
                rows,
                numeric=(3, 4, 5, 6),
            )
        )
        hidden = len(summary.transport_conversations) - len(conversations)
        if hidden > 0:
            lines.append("  ... {} more".format(hidden))
    else:
        lines.append("  no TCP or UDP conversations")

    talkers = summary.hosts[:limit]
    lines.append("")
    lines.append(style.title("top talkers"))
    if talkers:
        rows = [(host.address, human_bytes(host.bytes), str(host.frames)) for host in talkers]
        lines.extend(table(("host", "bytes", "frames"), rows, numeric=(1, 2)))
        hidden = len(summary.hosts) - len(talkers)
        if hidden > 0:
            lines.append("  ... {} more".format(hidden))
    else:
        lines.append("  no packets")

    if summary.errors:
        lines.append("")
        lines.append(style.title("decode problems"))
        for reason, count in summary.errors.most_common(8):
            lines.append("  {:>6}  {}".format(count, reason))
        if len(summary.errors) > 8:
            lines.append("  ... {} more reasons".format(len(summary.errors) - 8))

    if info.notes:
        lines.append("")
        lines.append(style.title("notes"))
        for note in info.notes[:8]:
            lines.append("  " + note)
        if len(info.notes) > 8:
            lines.append("  ... {} more".format(len(info.notes) - 8))

    return "\n".join(lines)


def render_flows(
    summary: Summary,
    top: int = 20,
    host: Optional[str] = None,
    port: Optional[int] = None,
    style: Optional[Style] = None,
) -> str:
    style = style or Style()
    conversations = [
        conversation
        for conversation in summary.transport_conversations
        if _matches(conversation, host, port)
    ]
    limit = top if top > 0 else len(conversations)
    shown = conversations[:limit]

    lines = ["pcaptally {}  flows".format(__version__)]
    if host:
        lines.append("host    {}".format(host))
    if port is not None:
        lines.append("port    {}".format(port))
    lines.append("flows   {}".format(len(conversations)))
    lines.append("")
    if not shown:
        lines.append("no matching flows")
        return "\n".join(lines)
    rows = [
        (
            conversation.protocol,
            str(conversation.a),
            str(conversation.b),
            str(conversation.frames),
            human_bytes(conversation.bytes),
            human_bytes(conversation.payload_bytes),
            "{:.3f} s".format(conversation.duration),
            str(conversation.retransmissions),
            str(conversation.resets),
        )
        for conversation in shown
    ]
    lines.extend(
        table(
            ("proto", "a", "b", "frames", "bytes", "payload", "duration", "retx", "rst"),
            rows,
            numeric=(3, 4, 5, 6, 7, 8),
        )
    )
    if len(conversations) > len(shown):
        lines.append("... {} more".format(len(conversations) - len(shown)))
    return "\n".join(lines)


def _matches(conversation: Conversation, host: Optional[str], port: Optional[int]) -> bool:
    if host and host not in (conversation.a.address, conversation.b.address):
        return False
    if port is not None and port not in (conversation.a.port, conversation.b.port):
        return False
    return True


def summary_json(
    summary: Summary,
    info: CaptureInfo,
    files: Sequence[str],
    top: int = 20,
    filtered: Optional[Iterable[Conversation]] = None,
) -> str:
    limit = top if top > 0 else None
    conversations = list(filtered) if filtered is not None else summary.transport_conversations
    if limit is not None:
        conversations = conversations[:limit]
    hosts = summary.hosts if limit is None else summary.hosts[:limit]
    payload = {
        "tool": "pcaptally",
        "version": __version__,
        "files": list(files),
        "capture": {
            "format": info.format,
            "interfaces": [
                {
                    "id": interface.id,
                    "linktype": interface.linktype,
                    "linktype_name": interface.linktype_name,
                    "snaplen": interface.snaplen,
                    "resolution": interface.resolution,
                }
                for interface in info.interfaces
            ],
            "notes": info.notes,
        },
        "window": {
            "first": timestamp(summary.first_ts) if summary.first_ts is not None else None,
            "last": timestamp(summary.last_ts) if summary.last_ts is not None else None,
            "duration_seconds": round(summary.duration, 6),
        },
        "totals": {
            "frames": summary.frames,
            "bytes": summary.bytes,
            "truncated_frames": summary.truncated_frames,
            "non_ip_frames": summary.non_ip_frames,
            "errors": dict(summary.errors.most_common()),
        },
        "protocols": {
            name: {"frames": counts[0], "bytes": counts[1]}
            for name, counts in sorted(summary.protocols.items())
        },
        "ip_versions": {str(version): count for version, count in sorted(summary.versions.items())},
        "tcp": {
            "segments": summary.tcp.packets,
            "connections": summary.tcp.connections,
            "data_segments": summary.tcp.data_segments,
            "retransmissions": summary.tcp.retransmissions,
            "retransmission_rate": round(summary.tcp.retransmission_rate, 6),
            "out_of_order": summary.tcp.out_of_order,
            "resets": summary.tcp.resets,
            "reset_rate": round(summary.tcp.reset_rate, 6),
        },
        "dns": {
            "queries": summary.dns.queries,
            "responses": summary.dns.responses,
            "matched": summary.dns.matched,
            "errors": summary.dns.errors,
            "error_rate": round(summary.dns.error_rate, 6),
            "by_rcode": {
                RCODE_NAMES.get(code, "RCODE_{}".format(code)): count
                for code, count in sorted(summary.dns.by_rcode.items())
            },
            "unanswered": summary.dns.unanswered,
            "unanswered_rate": round(summary.dns.unanswered_rate, 6),
            "truncated": summary.dns.truncated,
            "median_response_ms": (
                None
                if summary.dns.median_response_ms() is None
                else round(summary.dns.median_response_ms(), 3)
            ),
            "top_names": [
                {"name": name, "queries": count}
                for name, count in summary.dns.query_names.most_common(10)
            ],
        },
        "conversations": [_conversation(conversation) for conversation in conversations],
        "ip_conversations": [
            _conversation(conversation, ports=False)
            for conversation in (
                summary.ip_conversations if limit is None else summary.ip_conversations[:limit]
            )
        ],
        "hosts": [
            {"address": host.address, "frames": host.frames, "bytes": host.bytes} for host in hosts
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=False)


def _conversation(conversation: Conversation, ports: bool = True) -> Dict[str, object]:
    entry: Dict[str, object] = {
        "protocol": conversation.protocol,
        "a": str(conversation.a) if ports else conversation.a.address,
        "b": str(conversation.b) if ports else conversation.b.address,
        "frames": conversation.frames,
        "bytes": conversation.bytes,
        "payload_bytes": conversation.payload_bytes,
        "duration_seconds": round(conversation.duration, 6),
        "retransmissions": conversation.retransmissions,
        "resets": conversation.resets,
    }
    return entry
