"""Versioned passive adapters for synthetic fixtures and approved replay."""

from __future__ import annotations

from pathlib import Path

from ..provenance import IngestReject
from ..publish import Publisher
from .common import load_jsonl_fixture
from .flow_metadata import FlowMetadataAdapter
from .pcap_replay import PcapReplayAdapter
from .suricata_eve import SuricataEveAdapter
from .zeek_conn import ZeekConnAdapter

ZEEK_CONN = ZeekConnAdapter()
SURICATA_EVE = SuricataEveAdapter()
PCAP_REPLAY = PcapReplayAdapter()
FLOW_METADATA = FlowMetadataAdapter()

ADAPTERS = {
    ZEEK_CONN.source_id: ZEEK_CONN,
    SURICATA_EVE.source_id: SURICATA_EVE,
    PCAP_REPLAY.source_id: PCAP_REPLAY,
    FLOW_METADATA.source_id: FLOW_METADATA,
}

SOURCE_IDS = ("zeek_conn", "suricata_eve", "pcap_replay", "flow_metadata")


def ingest_fixture(path: Path, publisher: Publisher) -> None:
    """Parse one JSONL fixture into the publisher. Does not open an interface."""
    try:
        header, records = load_jsonl_fixture(Path(path))
    except IngestReject as exc:
        publisher.observe_reject(exc.sensor_id, exc.reason)
        return
    adapter = ADAPTERS.get(header.source_id)
    if adapter is None:
        publisher.observe_reject(header.sensor_id, "unknown_source")
        return
    if header.source_id == "pcap_replay":
        if records:
            publisher.observe_reject(header.sensor_id, "unexpected_record")
            return
        adapter.ingest_pcap(header, adapter.context(header), publisher)
        return
    if header.pcap_file is not None:
        publisher.observe_reject(header.sensor_id, "refused_pcap_path")
        return
    context = adapter.context(header)
    for raw in records:
        adapter.ingest_record(raw, context, publisher)
