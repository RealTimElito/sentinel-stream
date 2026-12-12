"""CSV iteration that stops before an exclusive row index.

The development loaders check the holdout boundary only after ``enumerate``
has already pulled the next record. Callers that must not request the first
forbidden Friday-morning row use this iterator instead. ``stop`` is exclusive:
``next`` is called only for indices in ``range(stop)``.
"""

from __future__ import annotations

from typing import Iterator, Optional, Sequence


def iter_bounded_records(
    reader: Iterator[Sequence[str]],
    stop: Optional[int],
) -> Iterator[tuple[int, Sequence[str]]]:
    """Yield ``(row_index, record)`` and do not fetch past ``stop``.

    ``stop is None`` reads an entire authorized capture. A non-negative
    ``stop`` performs exactly ``stop`` successful ``next`` calls, or fewer
    if the file ends first, and then returns without another fetch.
    """
    if stop is not None and stop < 0:
        raise ValueError("exclusive stop must be >= 0")
    if stop is None:
        for index, record in enumerate(reader):
            yield index, record
        return
    for index in range(stop):
        try:
            record = next(reader)
        except StopIteration:
            return
        yield index, record
