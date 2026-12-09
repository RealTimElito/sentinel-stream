"""Apply SQL migrations to an empty or existing durable database."""

from __future__ import annotations

from pathlib import Path

import psycopg

MIGRATION_TABLE = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)
"""


def apply_migrations(dsn: str, directory: str | Path) -> list[str]:
    """Apply unapplied ``*.sql`` files in filename order.

    Returns the versions applied by this call. A second call applies nothing.
    """
    paths = sorted(Path(directory).glob("*.sql"))
    applied: list[str] = []
    with psycopg.connect(dsn, autocommit=True, connect_timeout=5) as conn:
        conn.execute(MIGRATION_TABLE)
        for path in paths:
            version = path.name
            existing = conn.execute(
                "SELECT 1 FROM schema_migrations WHERE version = %s",
                (version,),
            ).fetchone()
            if existing:
                continue
            statements = _statements(path.read_text(encoding="utf-8"))
            with conn.transaction():
                for statement in statements:
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_migrations (version) VALUES (%s)",
                    (version,),
                )
            applied.append(version)
    return applied


def _statements(sql: str) -> list[str]:
    statements: list[str] = []
    current: list[str] = []
    for line in sql.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        current.append(line)
        if stripped.endswith(";"):
            text = "\n".join(current).strip()
            if text:
                statements.append(text)
            current = []
    tail = "\n".join(current).strip()
    if tail:
        statements.append(tail)
    return statements
