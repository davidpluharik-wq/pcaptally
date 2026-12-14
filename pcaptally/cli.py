"""Command line interface: one capture in, a summary or a flow listing out."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .flows import Tally
from .pcap import CaptureError, open_capture
from .render import Style, render_flows, render_summary, summary_json

__all__ = ["build_parser", "main"]

COMMANDS = ("summarize", "flows")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcaptally",
        description="Summarize a pcap or pcapng capture offline, without libpcap.",
    )
    parser.add_argument("--version", action="version", version="pcaptally {}".format(__version__))
    subparsers = parser.add_subparsers(dest="command", metavar="command")

    summarize = subparsers.add_parser(
        "summarize", help="totals, TCP health, DNS health and top conversations"
    )
    summarize.add_argument("capture", help="pcap or pcapng file, or - for standard input")
    _output_options(summarize)
    summarize.add_argument(
        "--max-retransmit-ratio",
        type=_percentage,
        metavar="PCT",
        help="exit 1 when retransmissions exceed this percentage of data segments",
    )
    summarize.add_argument(
        "--max-rst-ratio",
        type=_percentage,
        metavar="PCT",
        help="exit 1 when resets exceed this percentage of TCP segments",
    )
    summarize.add_argument(
        "--max-dns-error-ratio",
        type=_percentage,
        metavar="PCT",
        help="exit 1 when failed DNS responses exceed this percentage of responses",
    )

    flows = subparsers.add_parser("flows", help="list TCP and UDP conversations by bytes")
    flows.add_argument("capture", help="pcap or pcapng file, or - for standard input")
    _output_options(flows)
    flows.add_argument("--host", help="only conversations involving this address")
    flows.add_argument("--port", type=int, help="only conversations involving this port")

    return parser


def _output_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--top",
        type=int,
        default=20,
        metavar="N",
        help="print at most N conversations and hosts; 0 prints all (default 20)",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--no-color", action="store_true", help="never use ANSI colour")


def _percentage(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("{!r} is not a number".format(text)) from None
    if not 0.0 <= value <= 100.0:
        raise argparse.ArgumentTypeError("percentage must be between 0 and 100")
    return value


def main(argv: Optional[Sequence[str]] = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    # ``pcaptally capture.pcap`` is the common case, so the command can be omitted.
    if arguments and arguments[0] not in COMMANDS and not arguments[0].startswith("-"):
        arguments.insert(0, "summarize")

    parser = build_parser()
    args = parser.parse_args(arguments)
    if not args.command:
        parser.print_help()
        return 2
    if args.top < 0:
        parser.error("--top cannot be negative")

    try:
        tally = _run_capture(args.capture)
    except CaptureError as error:
        print("pcaptally: {}".format(error), file=sys.stderr)
        return 2

    style = Style(enabled=sys.stdout.isatty() and not args.no_color)
    summary = tally.summary()

    if args.command == "flows":
        if args.json:
            conversations = [
                conversation
                for conversation in summary.transport_conversations
                if (not args.host or args.host in (conversation.a.address, conversation.b.address))
                and (args.port is None or args.port in (conversation.a.port, conversation.b.port))
            ]
            print(
                summary_json(
                    summary,
                    tally.info,
                    [args.capture],
                    top=args.top,
                    filtered=conversations,
                )
            )
            return 0
        print(render_flows(summary, top=args.top, host=args.host, port=args.port, style=style))
        return 0

    if args.json:
        print(summary_json(summary, tally.info, [args.capture], top=args.top))
        return 0
    print(render_summary(summary, tally.info, [args.capture], top=args.top, style=style))
    # Without this, a piped run shows the threshold diagnostic before the summary it
    # refers to: stdout is block-buffered, stderr is not.
    sys.stdout.flush()
    return _check_thresholds(args, summary)


def _run_capture(capture: str) -> Tally:
    tally = Tally()
    source = Path(capture) if capture != "-" else "-"
    with open_capture(source) as reader:
        for frame in reader:
            tally.add_frame(frame)
        tally.info = reader.info
    return tally


def _check_thresholds(args: argparse.Namespace, summary) -> int:
    failures: List[str] = []
    checks = (
        (
            "retransmissions",
            summary.tcp.retransmission_rate,
            summary.tcp.data_segments,
            args.max_retransmit_ratio,
        ),
        ("resets", summary.tcp.reset_rate, summary.tcp.packets, args.max_rst_ratio),
        (
            "DNS errors",
            summary.dns.error_rate,
            summary.dns.responses,
            args.max_dns_error_ratio,
        ),
    )
    for name, rate, total, limit in checks:
        if limit is None or total == 0:
            continue
        if rate * 100.0 > limit:
            failures.append("{} {:.1f}% exceed the {:.1f}% limit".format(name, rate * 100.0, limit))
    if not failures:
        return 0
    for failure in failures:
        print("pcaptally: {}".format(failure), file=sys.stderr)
    return 1
