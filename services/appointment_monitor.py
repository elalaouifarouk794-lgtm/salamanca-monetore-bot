import hashlib
import os
import threading
import time
from typing import Any, Dict, Optional

import requests

from database import get_connection, utc_now_iso
from services.email_service import (
    send_availability_notification,
    send_manual_verification_notification,
)

OFFICIAL_PORTAL_URL = "https://sede.administracionespublicas.gob.es/icpplus/index.html"


def log_activity(level: str, category: str, message: str, is_demo: bool = False) -> None:
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO activity_logs (created_at, level, category, message, is_demo) VALUES (?, ?, ?, ?, ?)",
            (utc_now_iso(), level.upper(), category, message[:600], 1 if is_demo else 0),
        )


def get_setting(key: str, default: str = "") -> str:
    with get_connection() as conn:
        row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else default


def set_setting(key: str, value: str) -> None:
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO app_settings (key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (key, value, utc_now_iso()),
        )


def _check_portal_http(timeout_seconds: int = 15) -> Dict[str, Any]:
    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; SalamancaCitaMonitor/1.0; +manual-assisted)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
    }
    try:
        resp = requests.get(OFFICIAL_PORTAL_URL, headers=headers, timeout=timeout_seconds, allow_redirects=True)
        body_lower = (resp.text or "").lower()
        verification_markers = ("captcha", "recaptcha", "cloudflare", "challenge", "forbidden", "access denied")
        verification_required = resp.status_code in (403, 429, 503) or any(m in body_lower for m in verification_markers)

        if verification_required:
            status = "verification_required"
            summary = f"Portal responded HTTP {resp.status_code}; manual human/security verification is required."
        elif resp.status_code == 200:
            status = "portal_reachable_manual_check_required"
            summary = "Official ICPPlus portal is reachable (HTTP 200). Open manually to verify Salamanca TOMA DE HUELLAS slots."
        else:
            status = "degraded"
            summary = f"Official portal returned HTTP {resp.status_code}."

        fingerprint_source = f"{resp.status_code}:{status}:{len(resp.text or '') // 512}"
        fingerprint_hash = hashlib.sha256(fingerprint_source.encode("utf-8")).hexdigest()[:20]

        return {
            "source_mode": "safe_http",
            "is_demo": False,
            "portal_reachable": resp.status_code < 500,
            "http_status": resp.status_code,
            "availability_status": status,
            "verification_required": verification_required,
            "summary": summary,
            "fingerprint_hash": fingerprint_hash,
        }
    except requests.RequestException as exc:
        summary = f"Portal check failed: {type(exc).__name__}"
        return {
            "source_mode": "safe_http",
            "is_demo": False,
            "portal_reachable": False,
            "http_status": None,
            "availability_status": "unreachable",
            "verification_required": False,
            "summary": summary,
            "fingerprint_hash": hashlib.sha256(summary.encode("utf-8")).hexdigest()[:20],
        }


def _check_portal_playwright_readonly() -> Dict[str, Any]:
    """Read-only navigation check using Playwright when explicitly enabled. Never bypasses CAPTCHA/queues."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return _check_portal_http()

    headless = os.environ.get("PLAYWRIGHT_HEADLESS", "true").lower() != "false"
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=headless)
            context = browser.new_context(locale="es-ES")
            page = context.new_page()
            page.set_default_timeout(20000)
            resp = page.goto(OFFICIAL_PORTAL_URL, wait_until="domcontentloaded")
            status_code = resp.status if resp else None
            title = (page.title() or "").strip()
            content_lower = (page.content() or "").lower()
            browser.close()

        verification_required = (
            status_code in (403, 429, 503)
            or any(k in content_lower for k in ("captcha", "recaptcha", "cloudflare", "challenge"))
        )
        if verification_required:
            status = "verification_required"
            summary = f"Playwright read-only check detected verification challenge (status={status_code}). Stop and verify manually."
        else:
            status = "portal_reachable_manual_check_required"
            summary = f"Playwright read-only check loaded '{title or 'ICPPlus'}' (status={status_code}). Manual slot review required."

        fp = hashlib.sha256(f"pw:{status_code}:{title}".encode("utf-8")).hexdigest()[:20]
        return {
            "source_mode": "playwright_readonly",
            "is_demo": False,
            "portal_reachable": status_code is not None and status_code < 500,
            "http_status": status_code,
            "availability_status": status,
            "verification_required": verification_required,
            "summary": summary,
            "fingerprint_hash": fp,
        }
    except Exception as exc:
        log_activity("WARN", "monitor", f"Playwright check fell back to HTTP: {type(exc).__name__}")
        return _check_portal_http()


def run_single_check(trigger: str = "manual", force_demo: Optional[bool] = None) -> Dict[str, Any]:
    demo_enabled = force_demo if force_demo is not None else (get_setting("demo_mode_enabled", "false") == "true")
    timeout_s = int(os.environ.get("REQUEST_TIMEOUT_SECONDS", "15"))

    if demo_enabled:
        now_bucket = int(time.time()) // 1800
        result = {
            "source_mode": "demo_simulation",
            "is_demo": True,
            "portal_reachable": True,
            "http_status": 200,
            "availability_status": "demo_simulated_check",
            "verification_required": False,
            "summary": "[DEMO DATA - NOT REAL] Simulated Salamanca TOMA DE HUELLAS check for UI testing only.",
            "fingerprint_hash": hashlib.sha256(f"demo:{now_bucket}".encode("utf-8")).hexdigest()[:20],
        }
    else:
        allow_pw = get_setting("allow_playwright_check", "false") == "true"
        result = _check_portal_playwright_readonly() if allow_pw else _check_portal_http(timeout_s)

    checked_at = utc_now_iso()
    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO availability_records (
                checked_at, source_mode, is_demo, portal_reachable, http_status,
                availability_status, verification_required, summary, fingerprint_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                checked_at,
                result["source_mode"],
                1 if result["is_demo"] else 0,
                1 if result["portal_reachable"] else 0,
                result["http_status"],
                result["availability_status"],
                1 if result["verification_required"] else 0,
                result["summary"],
                result["fingerprint_hash"],
            ),
        )
        record_id = cur.lastrowid

        profile = conn.execute("SELECT notification_email FROM applicant_profile WHERE id = 1").fetchone()
        recipient = profile["notification_email"] if profile else None

    log_activity(
        "INFO",
        "monitor",
        f"[{trigger}] {result['summary']}",
        is_demo=bool(result["is_demo"]),
    )

    if not result["is_demo"]:
        if result["verification_required"] and get_setting("notify_on_verification", "true") == "true":
            send_manual_verification_notification(result["summary"], recipient=recipient)
        elif result["portal_reachable"] and get_setting("notify_on_availability", "true") == "true":
            send_availability_notification(result["summary"], result["fingerprint_hash"], recipient=recipient)

    result["id"] = record_id
    result["checked_at"] = checked_at
    return result


class MonitorWorker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._active_session_id: Optional[int] = None

    def is_running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def start(self, interval_seconds: Optional[int] = None) -> Dict[str, Any]:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return {"running": True, "session_id": self._active_session_id, "message": "Monitoring is already running."}

            configured = int(get_setting("monitor_interval_seconds", os.environ.get("MONITOR_INTERVAL_SECONDS", "300")))
            interval = max(60, min(3600, int(interval_seconds or configured)))
            set_setting("monitor_interval_seconds", str(interval))

            started_at = utc_now_iso()
            with get_connection() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO monitoring_sessions (status, mode, interval_seconds, started_at, notes)
                    VALUES ('running', 'safe_http', ?, ?, 'Started from dashboard')
                    """,
                    (interval, started_at),
                )
                self._active_session_id = cur.lastrowid

            self._stop_event.clear()
            self._thread = threading.Thread(target=self._loop, args=(interval,), daemon=True, name="cita-monitor")
            self._thread.start()
            log_activity("INFO", "session", f"Monitoring session #{self._active_session_id} started (interval={interval}s).")
            return {"running": True, "session_id": self._active_session_id, "interval_seconds": interval}

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            session_id = self._active_session_id
            self._active_session_id = None

        if session_id is not None:
            with get_connection() as conn:
                conn.execute(
                    "UPDATE monitoring_sessions SET status = 'stopped', ended_at = ? WHERE id = ? AND status = 'running'",
                    (utc_now_iso(), session_id),
                )
            log_activity("INFO", "session", f"Monitoring session #{session_id} stopped.")
        return {"running": False, "session_id": session_id}

    def _loop(self, interval: int) -> None:
        try:
            run_single_check(trigger="session_start")
        except Exception as exc:
            log_activity("ERROR", "monitor", f"Initial monitor check failed: {exc}")

        while not self._stop_event.wait(interval):
            try:
                run_single_check(trigger="scheduled")
            except Exception as exc:
                log_activity("ERROR", "monitor", f"Scheduled monitor check failed: {exc}")


monitor_worker = MonitorWorker()
