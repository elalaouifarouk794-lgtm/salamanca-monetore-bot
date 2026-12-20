import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def resolve_db_path() -> str:
    db_path = os.environ.get("DATABASE_PATH", "instance/salamanca_monitor.db")
    parent = os.path.dirname(db_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    return db_path


@contextmanager
def get_connection():
    db_path = resolve_db_path()
    conn = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS applicant_profile (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                full_name TEXT NOT NULL DEFAULT 'MOHAMED EL ALAOUI',
                nie_masked TEXT NOT NULL DEFAULT '',
                nationality TEXT NOT NULL DEFAULT 'Moroccan',
                province TEXT NOT NULL DEFAULT 'Salamanca',
                procedure_name TEXT NOT NULL DEFAULT 'POLICIA - TOMA DE HUELLAS (EXPEDICION DE TARJETA)',
                notification_email TEXT NOT NULL DEFAULT 'elalaouifarouk794@gmail.com',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS monitoring_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                status TEXT NOT NULL CHECK (status IN ('running', 'stopped')),
                mode TEXT NOT NULL DEFAULT 'safe_http',
                interval_seconds INTEGER NOT NULL DEFAULT 300,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                notes TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS availability_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                checked_at TEXT NOT NULL,
                source_mode TEXT NOT NULL,
                is_demo INTEGER NOT NULL DEFAULT 0,
                portal_reachable INTEGER NOT NULL DEFAULT 0,
                http_status INTEGER,
                availability_status TEXT NOT NULL,
                verification_required INTEGER NOT NULL DEFAULT 0,
                summary TEXT NOT NULL,
                fingerprint_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                level TEXT NOT NULL DEFAULT 'INFO',
                category TEXT NOT NULL,
                message TEXT NOT NULL,
                is_demo INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS notification_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sent_at TEXT NOT NULL,
                event_type TEXT NOT NULL,
                recipient TEXT NOT NULL,
                subject TEXT NOT NULL,
                status TEXT NOT NULL,
                dedupe_key TEXT NOT NULL,
                error_detail TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS booking_confirmations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                applicant_name TEXT NOT NULL,
                province TEXT NOT NULL DEFAULT 'Salamanca',
                procedure_name TEXT NOT NULL,
                appointment_date TEXT NOT NULL,
                appointment_time TEXT NOT NULL,
                office_location TEXT NOT NULL,
                confirmation_ref TEXT NOT NULL UNIQUE,
                applicant_approved INTEGER NOT NULL DEFAULT 1,
                verified_officially INTEGER NOT NULL DEFAULT 1,
                notes TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )

        now = utc_now_iso()
        conn.execute(
            """
            INSERT OR IGNORE INTO applicant_profile (
                id, full_name, nie_masked, nationality, province, procedure_name, notification_email, updated_at
            ) VALUES (1, ?, '', 'Moroccan', 'Salamanca', ?, ?, ?)
            """,
            (
                "MOHAMED EL ALAOUI",
                "POLICIA - TOMA DE HUELLAS (EXPEDICION DE TARJETA)",
                os.environ.get("EMAIL_TO", "elalaouifarouk794@gmail.com"),
                now,
            ),
        )

        default_settings = {
            "monitor_interval_seconds": os.environ.get("MONITOR_INTERVAL_SECONDS", "300"),
            "notify_on_availability": "true",
            "notify_on_verification": "true",
            "notify_on_confirmation": "true",
            "allow_playwright_check": os.environ.get("ALLOW_PLAYWRIGHT_CHECK", "false").lower(),
            "demo_mode_enabled": "false",
        }
        for key, value in default_settings.items():
            conn.execute(
                """
                INSERT OR IGNORE INTO app_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                """,
                (key, value, now),
            )
