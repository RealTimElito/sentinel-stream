"""Offline PCAP replay. Payload bytes are hashed for identity, then dropped."""

from __future__ import annotations

import socket
import struct
from decimal import Decimal
from typing import Iterator

from ..capture import PacketCapture
from ..provenance import IngestReject, canonical_decimal_seconds, sha256_hex
from ..publish import Publisher
from .base import PassiveAdapter
from .common import FixtureHeader, RecordContext, build_event, safe_pcap_path

_OFFLINE_PARSER = PacketCapture(interface="offline-replay")


class PcapReplayAdapter(PassiveAdapter):
    source_id = "pcap_replay"
    adapter_name = "pcap_replay"
    timestamp_basis = "pcap_record_unix"

    def ingest_pcap(
        self, header: FixtureHeader, context: RecordContext, publisher: Publisher
    ) -> None:
        if not header.pcap_file:
            publisher.observe_reject(context.sensor_id, "missing_pcap_file")
            return
        try:
            path = safe_pcap_path(header.path.parent, header.pcap_file)
            data = path.read_bytes()
        except IngestReject as exc:
            publisher.observe_reject(context.sensor_id, exc.reason)
            return
        except OSError:
            publisher.observe_reject(context.sensor_id, "pcap_unreadable")
            return
        self.ingest_pcap_bytes(data, context, publisher)

    def ingest_pcap_bytes(self, data: bytes, context: RecordContext, publisher: Publisher) -> None:
        iterator = iter_pcap_records(data)
        while True:
            try:
                raw_record, event_timestamp, frame = next(iterator)
            except StopIteration:
                break
            except IngestReject as exc:
                publisher.observe_reject(context.sensor_id, exc.reason)
                break
            try:
                event = _event_from_frame(raw_record, event_timestamp, frame, context)
            except IngestReject as exc:
                publisher.observe_reject(context.sensor_id, exc.reason)
            else:
                publisher.submit(event)
            del frame


def iter_pcap_records(data: bytes) -> Iterator[tuple[bytes, str, bytes]]:
    if len(data) < 24:
        raise IngestReject("malformed_pcap")
    magic = data[:4]
    if magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
        nanos = False
    elif magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
        nanos = False
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian = ">"
        nanos = True
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"
        nanos = True
    else:
        raise IngestReject("malformed_pcap")
    header = struct.unpack(endian + "IHHIIII", data[:24])
    if header[6] != 1:
        raise IngestReject("unsupported_linktype")
    offset = 24
    while offset < len(data):
        if len(data) - offset < 16:
            raise IngestReject("truncated_pcap")
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(
            endian + "IIII", data[offset : offset + 16]
        )
        start = offset
        offset += 16
        if incl_len > 65535 or offset + incl_len > len(data):
            raise IngestReject("truncated_pcap")
        frame = data[offset : offset + incl_len]
        raw_record = data[start : offset + incl_len]
        offset += incl_len
        scale = Decimal(1_000_000_000 if nanos else 1_000_000)
        limit = 1_000_000_000 if nanos else 1_000_000
        if ts_frac >= limit:
            raise IngestReject("malformed_pcap")
        event_timestamp = canonical_decimal_seconds(Decimal(ts_sec) + (Decimal(ts_frac) / scale))
        yield raw_record, event_timestamp, frame


def _event_from_frame(
    raw_record: bytes,
    event_timestamp: str,
    frame: bytes,
    context: RecordContext,
) -> dict:
    metadata = _OFFLINE_PARSER.extract_metadata(frame, 0.0)
    if metadata is None:
        raise IngestReject("unparsed_packet")
    event = build_event(
        context=context,
        sensor_id=context.sensor_id,
        event_timestamp=event_timestamp,
        src_ip=metadata.src_ip,
        dst_ip=metadata.dst_ip,
        src_port=metadata.src_port,
        dst_port=metadata.dst_port,
        protocol=metadata.protocol,
        adapter_record_id=sha256_hex(raw_record),
        packet_size=metadata.packet_size,
        tcp_flags=metadata.tcp_flags,
    )
    return event


def ethernet_ipv4_frame(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: int,
    payload: bytes = b"",
    tcp_flags: int = 0x02,
) -> bytes:
    """Build one Ethernet/IPv4 frame for a synthetic fixture. Not a live capture."""
    if protocol == 6:
        transport = struct.pack(
            "!HHLLBBHHH",
            src_port,
            dst_port,
            1,
            0,
            5 << 4,
            tcp_flags,
            65535,
            0,
            0,
        )
    elif protocol == 17:
        transport = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
    else:
        raise ValueError("synthetic frame helper supports TCP and UDP")
    total_length = 20 + len(transport) + len(payload)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        0,
        0,
        64,
        protocol,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    ethernet = struct.pack("!6s6sH", b"\x00" * 6, b"\x11" * 6, 0x0800)
    return ethernet + ip_header + transport + payload


def assemble_pcap(frames: list[tuple[int, int, bytes]]) -> bytes:
    """Classic pcap, big-endian timestamps, Ethernet link type, no file commentary."""
    chunks = [struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for ts_sec, ts_usec, frame in frames:
        chunks.append(struct.pack(">IIII", ts_sec, ts_usec, len(frame), len(frame)))
        chunks.append(frame)
    return b"".join(chunks)
