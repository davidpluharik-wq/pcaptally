"""Read pcap and pcapng captures with the standard library only.

The reader is deliberately strict about structure and lenient about content: a broken
block is an error, a truncated packet is a frame flagged as truncated. Every frame keeps
both the captured length and the original on-wire length, because the difference is what
tells an analyst their snap length was too small to see the payload they are counting.
"""

from __future__ import annotations

import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator, List, Optional, Tuple, Union

__all__ = [
    "CaptureError",
    "CaptureInfo",
    "Frame",
    "Interface",
    "LINKTYPE_NAMES",
    "Reader",
    "open_capture",
    "read_all",
]

# Link-layer types from the pcap registry. Only the ones decoded here are named; anything
# else is read and counted but not interpreted.
LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
LINKTYPE_LINUX_SLL2 = 276

LINKTYPE_NAMES = {
    LINKTYPE_NULL: "NULL",
    LINKTYPE_ETHERNET: "EN10MB",
    LINKTYPE_RAW: "RAW",
    LINKTYPE_LINUX_SLL: "LINUX_SLL",
    LINKTYPE_IPV4: "IPV4",
    LINKTYPE_IPV6: "IPV6",
    LINKTYPE_LINUX_SLL2: "LINUX_SLL2",
}

PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
}

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
# The byte-order magic as it appears in a little-endian file. A big-endian file
# carries the same four bytes reversed.
PCAPNG_BOM = b"\x4d\x3c\x2b\x1a"
MAX_BLOCK = 64 * 1024 * 1024


class CaptureError(Exception):
    """The file is not a capture we can read, or it ends in the middle of a record."""


@dataclass(frozen=True)
class Interface:
    """One pcapng interface description block."""

    id: int
    linktype: int
    snaplen: int
    resolution: int = 1_000_000
    offset: int = 0

    @property
    def linktype_name(self) -> str:
        return LINKTYPE_NAMES.get(self.linktype, "LINKTYPE_{}".format(self.linktype))


@dataclass(frozen=True)
class Frame:
    """One captured packet."""

    number: int
    timestamp: float
    captured: int
    original: int
    linktype: int
    data: bytes
    interface: int = 0

    @property
    def truncated(self) -> bool:
        return self.captured < self.original

    @property
    def linktype_name(self) -> str:
        return LINKTYPE_NAMES.get(self.linktype, "LINKTYPE_{}".format(self.linktype))


@dataclass
class CaptureInfo:
    """What the reader learned about the file, filled in as frames are produced."""

    format: str = "pcap"
    interfaces: List[Interface] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    frames: int = 0

    @property
    def linktypes(self) -> List[int]:
        return sorted({interface.linktype for interface in self.interfaces})


def open_capture(source: Union[str, Path, BinaryIO]) -> "Reader":
    """Open a capture from a path, ``-`` for standard input, or a binary stream."""

    if isinstance(source, (str, Path)):
        name = str(source)
        if name == "-":
            return Reader(_NonClosingStream(sys.stdin.buffer), "<stdin>")
        if not Path(name).is_file():
            raise CaptureError("no such capture: {}".format(name))
        return Reader(open(name, "rb"), name)
    return Reader(source, getattr(source, "name", "<stream>"))


class _NonClosingStream:
    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def seekable(self) -> bool:
        return False

    def close(self) -> None:
        pass


class Reader:
    """Iterate frames from a pcap or pcapng stream."""

    def __init__(self, stream: BinaryIO, name: str = "<stream>") -> None:
        self._stream = stream
        self._name = name
        self.info = CaptureInfo()
        self._closed = False

        first = self._read_exact(8, "file header")
        if first[:4] == PCAPNG_MAGIC:
            # The first section header is read as type, length and byte-order magic,
            # because the length only becomes interpretable once the magic is known.
            self._iterator = self._pcapng(first[4:] + self._read_exact(4, "section header"))
        elif first[:4] in PCAP_MAGICS:
            self._iterator = self._pcap(first[:4], first[4:])
        else:
            raise CaptureError(
                "{}: not a pcap or pcapng file (first bytes {})".format(name, first[:4].hex())
            )

    def __iter__(self) -> Iterator[Frame]:
        return self

    def __next__(self) -> Frame:
        return next(self._iterator)

    def __enter__(self) -> "Reader":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._stream.close()

    # -- helpers -------------------------------------------------------------------

    def _read_exact(self, size: int, what: str) -> bytes:
        data = self._stream.read(size)
        if len(data) != size:
            raise CaptureError("{}: capture ends inside the {}".format(self._name, what))
        return data

    def _frame(
        self,
        number: int,
        timestamp: float,
        captured: int,
        original: int,
        linktype: int,
        data: bytes,
        interface: int,
    ) -> Frame:
        self.info.frames = number
        return Frame(
            number=number,
            timestamp=timestamp,
            captured=captured,
            original=original,
            linktype=linktype,
            data=data,
            interface=interface,
        )

    # -- pcap ----------------------------------------------------------------------

    def _pcap(self, magic: bytes, header_start: bytes) -> Iterator[Frame]:
        endian, resolution = PCAP_MAGICS[magic]
        self.info.format = "pcap"
        header = header_start + self._read_exact(16, "pcap global header")
        major, minor, _zone, _sigfigs, snaplen, network = struct.unpack(endian + "HHiIII", header)
        if major != 2:
            self.info.notes.append(
                "pcap version {}.{} is not 2.x; reading it anyway".format(major, minor)
            )
        linktype = network & 0xFFFF
        self.info.interfaces.append(Interface(id=0, linktype=linktype, snaplen=snaplen))
        record = struct.Struct(endian + "IIII")
        number = 0
        while True:
            raw = self._stream.read(record.size)
            if not raw:
                return
            if len(raw) != record.size:
                raise CaptureError(
                    "{}: capture ends inside packet {} header".format(self._name, number + 1)
                )
            seconds, fraction, captured, original = record.unpack(raw)
            data = self._read_exact(captured, "packet {} data".format(number + 1))
            if original < captured:
                self.info.notes.append(
                    "packet {} claims {} on-wire bytes but captured {}".format(
                        number + 1, original, captured
                    )
                )
                original = captured
            number += 1
            yield self._frame(
                number,
                seconds + fraction / resolution,
                captured,
                original,
                linktype,
                data,
                0,
            )

    # -- pcapng --------------------------------------------------------------------

    def _pcapng(self, first_block: bytes) -> Iterator[Frame]:
        """Read pcapng blocks. ``first_block`` is the length and BOM of the first SHB."""

        self.info.format = "pcapng"
        length_bytes, bom = first_block[:4], first_block[4:8]
        if bom not in (PCAPNG_BOM, PCAPNG_BOM[::-1]):
            raise CaptureError("{}: first section has no valid byte-order magic".format(self._name))
        endian = "<" if bom == PCAPNG_BOM else ">"
        length = struct.unpack(endian + "I", length_bytes)[0]
        self._check_block_length(length)
        rest = self._read_exact(length - 12, "section header body")
        self._check_trailer(rest[-4:], length, endian)

        interfaces: List[Interface] = []
        number = 0
        while True:
            block = self._next_block(endian)
            if block is None:
                return
            block_type, body, endian = block
            if block_type == 0x0A0D0D0A:
                interfaces = []
                self.info.interfaces = []
            elif block_type == 1:
                interface = self._interface(len(interfaces), body, endian)
                interfaces.append(interface)
                self.info.interfaces.append(interface)
            elif block_type == 6:
                number += 1
                yield self._enhanced(number, body, endian, interfaces)
            elif block_type == 2:
                number += 1
                yield self._obsolete(number, body, endian, interfaces)
            elif block_type == 3:
                number += 1
                yield self._simple(number, body, endian, interfaces)
            # Name resolution, interface statistics and unknown block types carry no
            # packets; skipping unknown types is what makes newer pcapng versions safe.

    def _next_block(self, endian: str) -> Optional[Tuple[int, bytes, str]]:
        """Read one block. The returned endian is the section's, updated for an SHB."""

        head = self._stream.read(8)
        if not head:
            return None
        if len(head) != 8:
            raise CaptureError("{}: capture ends inside a block header".format(self._name))
        block_type = struct.unpack(endian + "I", head[:4])[0]
        length = struct.unpack(endian + "I", head[4:8])[0]

        if block_type == 0x0A0D0D0A:
            bom = self._read_exact(4, "section header")
            if bom not in (PCAPNG_BOM, PCAPNG_BOM[::-1]):
                raise CaptureError(
                    "{}: section header has no valid byte-order magic".format(self._name)
                )
            endian = "<" if bom == PCAPNG_BOM else ">"
            length = struct.unpack(endian + "I", head[4:8])[0]
            self._check_block_length(length)
            rest = self._read_exact(length - 12, "section header body")
            self._check_trailer(rest[-4:], length, endian)
            return block_type, bom + rest[:-4], endian

        self._check_block_length(length)
        body = self._read_exact(length - 12, "block body")
        self._check_trailer(self._read_exact(4, "block trailer"), length, endian)
        return block_type, body, endian

    def _check_block_length(self, length: int) -> None:
        if length < 12 or length > MAX_BLOCK or length % 4:
            raise CaptureError("{}: implausible block length {}".format(self._name, length))

    def _check_trailer(self, trailer: bytes, length: int, endian: str) -> None:
        if struct.unpack(endian + "I", trailer)[0] != length:
            raise CaptureError(
                "{}: block length {} does not match its trailer".format(self._name, length)
            )

    def _interface(self, interface_id: int, body: bytes, endian: str) -> Interface:
        if len(body) < 8:
            raise CaptureError("interface description block is too short")
        linktype, _reserved, snaplen = struct.unpack(endian + "HHI", body[:8])
        resolution = 1_000_000
        offset = 0
        for code, value in _options(body[8:], endian):
            if code == 9 and value:
                raw = value[0]
                resolution = 2 ** (raw & 0x7F) if raw & 0x80 else 10**raw
            elif code == 14 and len(value) >= 8:
                offset = struct.unpack(endian + "q", value[:8])[0]
        return Interface(
            id=interface_id,
            linktype=linktype,
            snaplen=snaplen,
            resolution=resolution,
            offset=offset,
        )

    def _enhanced(
        self, number: int, body: bytes, endian: str, interfaces: List[Interface]
    ) -> Frame:
        if len(body) < 20:
            raise CaptureError("enhanced packet block is too short")
        interface_id, high, low, captured, original = struct.unpack(endian + "IIIII", body[:20])
        interface = self._interface_or_default(interface_id, interfaces)
        data = body[20 : 20 + captured]
        if len(data) != captured:
            raise CaptureError(
                "enhanced packet block claims {} bytes but holds {}".format(captured, len(data))
            )
        timestamp = ((high << 32) | low) / interface.resolution + interface.offset
        return self._frame(
            number,
            timestamp,
            captured,
            max(original, captured),
            interface.linktype,
            data,
            interface_id,
        )

    def _obsolete(
        self, number: int, body: bytes, endian: str, interfaces: List[Interface]
    ) -> Frame:
        if len(body) < 20:
            raise CaptureError("packet block is too short")
        interface_id, _drops, high, low, captured, original = struct.unpack(
            endian + "HHIIII", body[:20]
        )
        interface = self._interface_or_default(interface_id, interfaces)
        data = body[20 : 20 + captured]
        timestamp = ((high << 32) | low) / interface.resolution + interface.offset
        return self._frame(
            number,
            timestamp,
            captured,
            max(original, captured),
            interface.linktype,
            data,
            interface_id,
        )

    def _simple(self, number: int, body: bytes, endian: str, interfaces: List[Interface]) -> Frame:
        if len(body) < 4:
            raise CaptureError("simple packet block is too short")
        original = struct.unpack(endian + "I", body[:4])[0]
        interface = interfaces[0] if interfaces else Interface(0, LINKTYPE_ETHERNET, 0)
        # A simple packet block has no captured-length field, so the only honest reading
        # is what the block actually holds; padding is indistinguishable from payload.
        captured = min(original, len(body) - 4)
        data = body[4 : 4 + captured]
        # A simple packet block carries no timestamp, so its frame lands at epoch zero.
        return self._frame(
            number,
            0.0,
            captured,
            max(original, captured),
            interface.linktype,
            data,
            interface.id,
        )

    @staticmethod
    def _interface_or_default(interface_id: int, interfaces: List[Interface]) -> Interface:
        if interface_id < len(interfaces):
            return interfaces[interface_id]
        raise CaptureError(
            "packet references interface {} but the section declares {}".format(
                interface_id, len(interfaces)
            )
        )


def _options(body: bytes, endian: str) -> Iterator[Tuple[int, bytes]]:
    """Yield (code, value) from a pcapng option list, stopping at opt_endofopt."""

    position = 0
    while position + 4 <= len(body):
        code, length = struct.unpack(endian + "HH", body[position : position + 4])
        position += 4
        if code == 0:
            return
        value = body[position : position + length]
        position += (length + 3) & ~3
        yield code, value


def read_all(source: Union[str, Path, BinaryIO]) -> Tuple[List[Frame], CaptureInfo]:
    """Convenience for tests and small captures: read every frame into a list."""

    with open_capture(source) as reader:
        frames = list(reader)
        return frames, reader.info
