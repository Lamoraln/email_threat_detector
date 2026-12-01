import json
import os
import sqlite3

from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path

from .risk_engine import ALERT_THRESHOLD, HIGH_THRESHOLD


DB_PATH = Path(os.getenv("ETD_DB_PATH", Path(__file__).resolve().parent.parent / "phishing_detector.db"))
SUMMARY_FIELDS = "id, timestamp, sender_ip, mail_from, subject, global_risk_score, risk_category, risk_level, source, review"


@contextmanager
def _connection():
    with closing(sqlite3.connect(DB_PATH, timeout=10)) as connection, connection:
        connection.row_factory = sqlite3.Row
        connection.create_function("casefold", 1, lambda value: (value or "").casefold())
        yield connection


def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _connection() as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                sender_ip TEXT,
                mail_from TEXT,
                subject TEXT,
                global_risk_score REAL,
                risk_category TEXT,
                details_json TEXT
            )
        """)
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(scan_logs)")}
        for column, default in (("risk_level", "low"), ("source", "legacy"), ("review", "pending")):
            if column not in columns:
                connection.execute(f"ALTER TABLE scan_logs ADD COLUMN {column} TEXT NOT NULL DEFAULT '{default}'")
        if "risk_level" not in columns:
            connection.execute("""
                UPDATE scan_logs SET risk_level = CASE
                    WHEN global_risk_score >= ? THEN 'high'
                    WHEN global_risk_score >= ? THEN 'medium'
                    ELSE 'low' END
            """, (HIGH_THRESHOLD, ALERT_THRESHOLD))
        connection.execute("CREATE INDEX IF NOT EXISTS scan_logs_risk ON scan_logs(risk_level, id)")


def save_scan_result(sender_ip, mail_from, subject, verdict, *, source="smtp"):
    risk_level = verdict.get("risk_level")
    if risk_level is None:
        score = verdict["global_risk_score"]
        risk_level = "high" if score >= HIGH_THRESHOLD else "medium" if score >= ALERT_THRESHOLD else "low"
    with _connection() as connection:
        cursor = connection.execute(f"""
            INSERT INTO scan_logs (
                timestamp, sender_ip, mail_from, subject, global_risk_score, risk_category,
                details_json, risk_level, source
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            RETURNING {SUMMARY_FIELDS}, details_json
        """, (
            datetime.now().astimezone().isoformat(timespec="seconds"),
            sender_ip, mail_from, subject, verdict["global_risk_score"], verdict["risk_category"],
            json.dumps(verdict, ensure_ascii=False), risk_level, source,
        ))
        return _scan(cursor.fetchone())


def _scan(row):
    if row is None:
        return None
    item = dict(row)
    if "details_json" in item:
        item["details"] = json.loads(item.pop("details_json"))
    return item


def get_scan(scan_id):
    with _connection() as connection:
        return _scan(connection.execute(
            f"SELECT {SUMMARY_FIELDS}, details_json FROM scan_logs WHERE id = ?", (scan_id,)
        ).fetchone())


def get_all_scans():
    with _connection() as connection:
        rows = connection.execute(f"SELECT {SUMMARY_FIELDS}, details_json FROM scan_logs ORDER BY id DESC")
        return [_scan(row) for row in rows]


def _history_filter(query, risk, source, review):
    filters, values = [], []
    if query:
        filters.append("(instr(casefold(subject), ?) > 0 OR instr(casefold(mail_from), ?) > 0)")
        values.extend((query.casefold(), query.casefold()))
    for column, value in (("risk_level", risk), ("source", source), ("review", review)):
        if value:
            filters.append(f"{column} = ?")
            values.append(value)
    return (" WHERE " + " AND ".join(filters)) if filters else "", values


def get_history(query="", risk=None, source=None, review=None, limit=20, offset=0):
    where, values = _history_filter(query, risk, source, review)
    with _connection() as connection:
        connection.execute("BEGIN")
        total = connection.execute(f"SELECT COUNT(*) FROM scan_logs{where}", values).fetchone()[0]
        rows = connection.execute(
            f"SELECT {SUMMARY_FIELDS} FROM scan_logs{where} ORDER BY id DESC LIMIT ? OFFSET ?",
            (*values, limit, offset),
        )
        return {"items": [dict(row) for row in rows], "total": total, "limit": limit, "offset": offset}


def export_rows(query="", risk=None, source=None, review=None):
    where, values = _history_filter(query, risk, source, review)
    with _connection() as connection:
        yield from connection.execute(f"SELECT {SUMMARY_FIELDS} FROM scan_logs{where} ORDER BY id DESC", values)


def get_stats():
    with _connection() as connection:
        counts = connection.execute("""
            SELECT COUNT(*) AS total,
                COUNT(CASE WHEN risk_level = 'high' THEN 1 END) AS high,
                COUNT(CASE WHEN risk_level = 'medium' THEN 1 END) AS medium,
                COUNT(CASE WHEN risk_level = 'low' THEN 1 END) AS low,
                COUNT(CASE WHEN review != 'pending' THEN 1 END) AS reviewed
            FROM scan_logs
        """).fetchone()
        return dict(counts)


def review_scan(scan_id, review):
    with _connection() as connection:
        result = connection.execute("UPDATE scan_logs SET review = ? WHERE id = ?", (review, scan_id))
        return result.rowcount > 0


def delete_scan(scan_id):
    with _connection() as connection:
        return connection.execute("DELETE FROM scan_logs WHERE id = ?", (scan_id,)).rowcount > 0


def clear_all_scans():
    with _connection() as connection:
        connection.execute("DELETE FROM scan_logs")
