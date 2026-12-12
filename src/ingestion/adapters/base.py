"""Shared adapter loop. Parsing stays in the versioned adapter modules."""

from __future__ import annotations

from typing import Any

from ..provenance import ADAPTER_VERSION, IngestReject
from ..publish import Publisher
from .common import FixtureHeader, RecordContext, decode_json_object, resolve_sensor_id


class PassiveAdapter:
    source_id = ""
    adapter_name = ""
    timestamp_basis = ""

    def context(self, header: FixtureHeader) -> RecordContext:
        return RecordContext(
            sensor_id=header.sensor_id,
            source_id=self.source_id,
            input_class=header.input_class,
            evidence_ref=header.fixture_id,
            adapter_name=self.adapter_name,
            adapter_version=ADAPTER_VERSION,
            timestamp_basis=self.timestamp_basis,
        )

    def ingest_record(self, raw: bytes, context: RecordContext, publisher: Publisher) -> None:
        sensor_id = context.sensor_id
        try:
            event = self.parse_record(raw, context)
        except IngestReject as exc:
            publisher.observe_reject(exc.sensor_id or sensor_id, exc.reason)
            return
        publisher.submit(event)

    def parse_record(self, raw: bytes, context: RecordContext) -> dict[str, Any]:
        record = decode_json_object(raw)
        try:
            sensor_id = resolve_sensor_id(record, context)
        except IngestReject as exc:
            if exc.sensor_id is None:
                exc.sensor_id = context.sensor_id
            raise
        try:
            return self.build_event(record, raw, context, sensor_id)
        except IngestReject as exc:
            if exc.sensor_id is None:
                exc.sensor_id = sensor_id
            raise

    def build_event(
        self,
        record: dict[str, Any],
        raw: bytes,
        context: RecordContext,
        sensor_id: str,
    ) -> dict[str, Any]:
        raise IngestReject("unsupported_source")

    def ingest_pcap(
        self, header: FixtureHeader, context: RecordContext, publisher: Publisher
    ) -> None:
        publisher.observe_reject(context.sensor_id, "unsupported_source")
