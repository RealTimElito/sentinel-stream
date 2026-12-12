"""The exclusive stop must not fetch the first forbidden row."""

from __future__ import annotations

from typing import Iterator, List, Sequence

import pytest

from src.detection.bounded_reader import iter_bounded_records


class _CountingReader:
    """Iterator that records every fetch. ``next`` is the only way to read."""

    def __init__(self, rows: Sequence[Sequence[str]]) -> None:
        self._rows = list(rows)
        self.fetches = 0

    def __iter__(self) -> Iterator[Sequence[str]]:
        return self

    def __next__(self) -> Sequence[str]:
        if self.fetches >= len(self._rows):
            raise StopIteration
        row = self._rows[self.fetches]
        self.fetches += 1
        return row


def test_exclusive_stop_does_not_fetch_the_boundary_row() -> None:
    rows = [[str(index)] for index in range(10)]
    reader = _CountingReader(rows)
    yielded = list(iter_bounded_records(reader, 4))
    assert [index for index, _record in yielded] == [0, 1, 2, 3]
    assert reader.fetches == 4
    assert rows[4][0] == "4"
    assert all(record[0] != "4" for _index, record in yielded)


def test_friday_boundary_is_not_requested() -> None:
    """Index 78426 is the first forbidden Friday-morning row."""
    stop = 78426
    rows = [[str(index)] for index in range(stop + 3)]
    reader = _CountingReader(rows)
    last_index = -1
    count = 0
    for index, record in iter_bounded_records(reader, stop):
        last_index = index
        count += 1
        assert record[0] != str(stop)
    assert count == stop
    assert last_index == stop - 1
    assert reader.fetches == stop


def test_zero_stop_fetches_nothing() -> None:
    reader = _CountingReader([["only"]])
    assert list(iter_bounded_records(reader, 0)) == []
    assert reader.fetches == 0


def test_negative_stop_is_rejected() -> None:
    reader = _CountingReader([["row"]])
    with pytest.raises(ValueError, match="exclusive stop"):
        list(iter_bounded_records(reader, -1))


def test_short_file_stops_at_end_without_an_extra_fetch() -> None:
    reader = _CountingReader([["a"], ["b"]])
    assert [index for index, _record in iter_bounded_records(reader, 5)] == [0, 1]
    assert reader.fetches == 2


def test_authorized_whole_file_reads_every_row() -> None:
    reader = _CountingReader([["a"], ["b"], ["c"]])
    records: List[str] = [record[0] for _index, record in iter_bounded_records(reader, None)]
    assert records == ["a", "b", "c"]
    assert reader.fetches == 3
