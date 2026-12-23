"""One-way, idempotent copy of core SQLite records into PostgreSQL.

This utility does not switch the running API to PostgreSQL. Take a backup first.
"""
import argparse
import sqlite3
from datetime import datetime
from pathlib import Path

from sqlalchemy import text

from app.postgres_backend import get_engine, migrate_schema


def _timestamp(value):
    if value is None:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed


def migrate_sqlite(source: str):
    source_path = Path(source).expanduser().resolve()
    if not source_path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {source_path}")
    migrate_schema()
    sqlite_db = sqlite3.connect(str(source_path))
    sqlite_db.row_factory = sqlite3.Row
    engine = get_engine()
    copied = {}
    try:
        with engine.begin() as target:
            users = sqlite_db.execute(
                "SELECT id,email,password_hash FROM users ORDER BY id"
            ).fetchall()
            for row in users:
                target.execute(text("""INSERT INTO users(id,email,password_hash)
                    VALUES(:id,:email,:password_hash) ON CONFLICT(id) DO NOTHING"""), dict(row))
            copied["users"] = len(users)

            transactions = sqlite_db.execute(
                "SELECT id,owner_id,amount,currency,reference FROM transactions ORDER BY id"
            ).fetchall()
            for row in transactions:
                target.execute(text("""INSERT INTO transactions(id,owner_id,amount,currency,reference)
                    VALUES(:id,:owner_id,:amount,:currency,:reference)
                    ON CONFLICT(id) DO NOTHING"""), dict(row))
            copied["transactions"] = len(transactions)

            events = sqlite_db.execute(
                "SELECT id,created_at,event_type,severity,description FROM security_events ORDER BY id"
            ).fetchall()
            for row in events:
                record = dict(row)
                record["created_at"] = _timestamp(record["created_at"])
                target.execute(text("""INSERT INTO security_events
                    (id,created_at,event_type,severity,description)
                    VALUES(:id,:created_at,:event_type,:severity,:description)
                    ON CONFLICT(id) DO NOTHING"""), record)
            copied["security_events"] = len(events)

            revoked = sqlite_db.execute(
                "SELECT jti,expires_at,revoked_at FROM revoked_tokens"
            ).fetchall()
            for row in revoked:
                record = dict(row)
                record["revoked_at"] = _timestamp(record["revoked_at"])
                target.execute(text("""INSERT INTO revoked_tokens(jti,expires_at,revoked_at)
                    VALUES(:jti,:expires_at,:revoked_at) ON CONFLICT(jti) DO NOTHING"""), record)
            copied["revoked_tokens"] = len(revoked)

            sequence_updates = {
                "users": """
                    SELECT setval(pg_get_serial_sequence('users', 'id'),
                        GREATEST(COALESCE(MAX(id), 1), 1), COUNT(*) > 0)
                    FROM users
                """,
                "transactions": """
                    SELECT setval(pg_get_serial_sequence('transactions', 'id'),
                        GREATEST(COALESCE(MAX(id), 1), 1), COUNT(*) > 0)
                    FROM transactions
                """,
                "security_events": """
                    SELECT setval(pg_get_serial_sequence('security_events', 'id'),
                        GREATEST(COALESCE(MAX(id), 1), 1), COUNT(*) > 0)
                    FROM security_events
                """,
            }
            for statement in sequence_updates.values():
                target.execute(text(statement))
    finally:
        sqlite_db.close()
    return {"source": str(source_path), "copied_rows": copied,
            "note": "Core records copied idempotently; API routes still use SQLite."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Copy PayShield core SQLite data to PostgreSQL.")
    parser.add_argument("--sqlite", default="payshield.db", help="Path to source SQLite database")
    args = parser.parse_args()
    print(migrate_sqlite(args.sqlite))
