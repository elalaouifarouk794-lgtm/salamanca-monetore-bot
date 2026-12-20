import os
import re
import secrets
import time
from collections import defaultdict, deque
from functools import wraps
from typing import Callable, Dict

from dotenv import load_dotenv
from flask import Flask, jsonify, make_response, request, send_from_directory, session

from database import get_connection, init_db, utc_now_iso
from services.appointment_monitor import (
    OFFICIAL_PORTAL_URL,
    get_setting,
    log_activity,
    monitor_worker,
    run_single_check,
    set_setting,
)
from services.email_service import (
    get_smtp_config,
    send_booking_confirmation_notification,
    send_test_email,
)

load_dotenv()

app = Flask(__name__, static_folder=".", static_url_path="")
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("FLASK_ENV", "production").lower() == "production"

init_db()

_RATE_BUCKETS: Dict[str, deque] = defaultdict(deque)


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def rate_limited(func: Callable) -> Callable:
    @wraps(func)
    def wrapper(*args, **kwargs):
        window = int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "60"))
        limit = int(os.environ.get("RATE_LIMIT_MAX_REQUESTS", "30"))
        now = time.time()
        bucket = _RATE_BUCKETS[_client_ip()]
        while bucket and now - bucket[0] > window:
            bucket.popleft()
        if len(bucket) >= limit:
            return jsonify({"ok": False, "error": "Rate limit exceeded. Please wait and retry."}), 429
        bucket.append(now)
        return func(*args, **kwargs)

    return wrapper


def ensure_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(24)
        session["csrf_token"] = token
    return token


def require_csrf(func: Callable) -> Callable:
    @wraps(func)
    def wrapper(*args, **kwargs):
        expected = session.get("csrf_token", "")
        provided = request.headers.get("X-CSRF-Token", "")
        if not expected or not provided or not secrets.compare_digest(expected, provided):
            return jsonify({"ok": False, "error": "Invalid or missing CSRF token."}), 403
        return func(*args, **kwargs)

    return wrapper


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none';"
    )
    return response


def mask_nie(nie_raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]", "", (nie_raw or "").upper())
    if not cleaned:
        return ""
    if len(cleaned) <= 4:
        return "*" * len(cleaned)
    return f"{cleaned[:2]}{'*' * (len(cleaned) - 4)}{cleaned[-2:]}"


def is_valid_email(email: str) -> bool:
    return bool(re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email or ""))


@app.get("/")
def index():
    ensure_csrf_token()
    return send_from_directory(".", "index.html")


@app.get("/api/health")
@rate_limited
def health():
    token = ensure_csrf_token()
    smtp = get_smtp_config()
    try:
        with get_connection() as conn:
            conn.execute("SELECT 1").fetchone()
        db_ok = True
    except Exception:
        db_ok = False

    return jsonify(
        {
            "ok": db_ok,
            "service": "SALAMANCA CITA MONITOR AI",
            "timestamp": utc_now_iso(),
            "db_connected": db_ok,
            "smtp_configured": bool(smtp["configured"]),
            "monitoring_running": monitor_worker.is_running(),
            "official_portal_url": OFFICIAL_PORTAL_URL,
            "csrf_token": token,
        }
    )


@app.get("/api/dashboard")
@rate_limited
def dashboard_state():
    ensure_csrf_token()
    with get_connection() as conn:
        profile = dict(conn.execute("SELECT * FROM applicant_profile WHERE id = 1").fetchone())
        latest_check_row = conn.execute(
            "SELECT * FROM availability_records ORDER BY id DESC LIMIT 1"
        ).fetchone()
        availability = [
            dict(r) for r in conn.execute("SELECT * FROM availability_records ORDER BY id DESC LIMIT 25").fetchall()
        ]
        sessions = [
            dict(r) for r in conn.execute("SELECT * FROM monitoring_sessions ORDER BY id DESC LIMIT 15").fetchall()
        ]
        logs = [
            dict(r) for r in conn.execute("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 50").fetchall()
        ]
        notifications = [
            dict(r) for r in conn.execute("SELECT * FROM notification_history ORDER BY id DESC LIMIT 30").fetchall()
        ]
        confirmations = [
            dict(r) for r in conn.execute("SELECT * FROM booking_confirmations ORDER BY id DESC LIMIT 20").fetchall()
        ]
        settings_rows = conn.execute("SELECT key, value FROM app_settings").fetchall()

    settings = {r["key"]: r["value"] for r in settings_rows}
    smtp = get_smtp_config()

    return jsonify(
        {
            "ok": True,
            "csrf_token": session["csrf_token"],
            "official_portal_url": OFFICIAL_PORTAL_URL,
            "procedure": "POLICIA - TOMA DE HUELLAS (EXPEDICION DE TARJETA)",
            "province": "Salamanca",
            "profile": profile,
            "monitoring": {
                "running": monitor_worker.is_running(),
                "latest_check": dict(latest_check_row) if latest_check_row else None,
                "sessions": sessions,
            },
            "availability": availability,
            "logs": logs,
            "notifications": notifications,
            "confirmations": confirmations,
            "settings": settings,
            "smtp_status": {
                "host": smtp["host"],
                "port": smtp["port"],
                "configured": smtp["configured"],
                "default_recipient": smtp["default_to"],
            },
        }
    )


@app.put("/api/profile")
@rate_limited
@require_csrf
def update_profile():
    data = request.get_json(silent=True) or {}
    full_name = str(data.get("full_name", "")).strip()
    nie_raw = str(data.get("nie", "")).strip()
    nationality = str(data.get("nationality", "Moroccan")).strip()
    province = str(data.get("province", "Salamanca")).strip()
    procedure_name = str(data.get("procedure_name", "POLICIA - TOMA DE HUELLAS (EXPEDICION DE TARJETA)")).strip()
    notification_email = str(data.get("notification_email", "")).strip()

    if len(full_name) < 2 or len(full_name) > 120:
        return jsonify({"ok": False, "error": "Full name must be between 2 and 120 characters."}), 400
    if not is_valid_email(notification_email):
        return jsonify({"ok": False, "error": "Please provide a valid notification email address."}), 400
    if nie_raw and not re.match(r"^[XYZxyz][0-9]{7}[A-Za-z]$", re.sub(r"[\s-]", "", nie_raw)):
        return jsonify({"ok": False, "error": "NIE format must match Spanish NIE (e.g. X1234567A) or be left blank."}), 400

    with get_connection() as conn:
        current = conn.execute("SELECT nie_masked FROM applicant_profile WHERE id = 1").fetchone()
        nie_masked = mask_nie(nie_raw) if nie_raw else (current["nie_masked"] if current else "")
        conn.execute(
            """
            UPDATE applicant_profile
            SET full_name = ?, nie_masked = ?, nationality = ?, province = ?, procedure_name = ?, notification_email = ?, updated_at = ?
            WHERE id = 1
            """,
            (full_name, nie_masked, nationality or "Moroccan", province or "Salamanca", procedure_name, notification_email, utc_now_iso()),
        )

    log_activity("INFO", "profile", "Applicant profile updated (NIE masked; raw NIE never persisted).")
    return jsonify({"ok": True, "nie_masked": nie_masked})


@app.post("/api/monitor/start")
@rate_limited
@require_csrf
def monitor_start():
    data = request.get_json(silent=True) or {}
    interval = data.get("interval_seconds")
    if interval is not None:
        try:
            interval_int = int(interval)
            if interval_int < 60 or interval_int > 3600:
                return jsonify({"ok": False, "error": "Interval must be between 60 and 3600 seconds."}), 400
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "Interval must be an integer."}), 400
    else:
        interval_int = None

    result = monitor_worker.start(interval_seconds=interval_int)
    return jsonify({"ok": True, **result})


@app.post("/api/monitor/stop")
@rate_limited
@require_csrf
def monitor_stop():
    result = monitor_worker.stop()
    return jsonify({"ok": True, **result})


@app.post("/api/monitor/check")
@rate_limited
@require_csrf
def monitor_check():
    data = request.get_json(silent=True) or {}
    force_demo = data.get("demo") if isinstance(data.get("demo"), bool) else None
    result = run_single_check(trigger="manual", force_demo=force_demo)
    return jsonify({"ok": True, "record": result})


@app.post("/api/notifications/test")
@rate_limited
@require_csrf
def notifications_test():
    data = request.get_json(silent=True) or {}
    recipient = str(data.get("recipient", "")).strip() or None
    if recipient and not is_valid_email(recipient):
        return jsonify({"ok": False, "error": "Invalid recipient email address."}), 400

    ok, message = send_test_email(recipient=recipient)
    log_activity("INFO" if ok else "WARN", "email", f"Test email: {message}")
    return jsonify({"ok": ok, "message": message}), (200 if ok else 400)


@app.post("/api/bookings/confirm")
@rate_limited
@require_csrf
def confirm_booking():
    data = request.get_json(silent=True) or {}
    applicant_approved = bool(data.get("applicant_approved"))
    verified_officially = bool(data.get("verified_officially"))
    confirmation_ref = re.sub(r"[^A-Za-z0-9-]", "", str(data.get("confirmation_ref", "")).upper())
    appointment_date = str(data.get("appointment_date", "")).strip()
    appointment_time = str(data.get("appointment_time", "")).strip()
    office_location = str(data.get("office_location", "Comisaria de Salamanca")).strip()
    notes = str(data.get("notes", "")).strip()

    if not applicant_approved or not verified_officially:
        return jsonify(
            {
                "ok": False,
                "error": "Both explicit applicant approval and official portal confirmation are required.",
            }
        ), 400

    if len(confirmation_ref) < 5 or len(confirmation_ref) > 40:
        return jsonify({"ok": False, "error": "Official confirmation reference must be 5-40 characters."}), 400
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", appointment_date):
        return jsonify({"ok": False, "error": "Appointment date must be YYYY-MM-DD."}), 400
    if not re.match(r"^\d{2}:\d{2}$", appointment_time):
        return jsonify({"ok": False, "error": "Appointment time must be HH:MM."}), 400

    with get_connection() as conn:
        profile = conn.execute("SELECT full_name, province, procedure_name, notification_email FROM applicant_profile WHERE id = 1").fetchone()
        applicant_name = profile["full_name"] if profile else "MOHAMED EL ALAOUI"
        province = profile["province"] if profile else "Salamanca"
        procedure_name = profile["procedure_name"] if profile else "POLICIA - TOMA DE HUELLAS"
        recipient = profile["notification_email"] if profile else None

        try:
            conn.execute(
                """
                INSERT INTO booking_confirmations (
                    created_at, applicant_name, province, procedure_name,
                    appointment_date, appointment_time, office_location,
                    confirmation_ref, applicant_approved, verified_officially, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?)
                """,
                (
                    utc_now_iso(),
                    applicant_name,
                    province,
                    procedure_name,
                    appointment_date,
                    appointment_time,
                    office_location,
                    confirmation_ref,
                    notes[:300],
                ),
            )
        except Exception as exc:
            return jsonify({"ok": False, "error": f"Could not save confirmation: {exc}"}), 409

    log_activity("INFO", "booking", f"Verified booking confirmation saved: {confirmation_ref}")

    email_sent = False
    email_msg = "Confirmation notification disabled."
    if get_setting("notify_on_confirmation", "true") == "true":
        email_sent, email_msg = send_booking_confirmation_notification(
            confirmation_ref=confirmation_ref,
            applicant_name=applicant_name,
            appointment_date=appointment_date,
            appointment_time=appointment_time,
            office_location=office_location,
            recipient=recipient,
        )

    return jsonify({"ok": True, "confirmation_ref": confirmation_ref, "email_sent": email_sent, "email_message": email_msg})


@app.put("/api/settings")
@rate_limited
@require_csrf
def update_settings():
    data = request.get_json(silent=True) or {}
    allowed_keys = {
        "monitor_interval_seconds",
        "notify_on_availability",
        "notify_on_verification",
        "notify_on_confirmation",
        "allow_playwright_check",
        "demo_mode_enabled",
    }

    for key in allowed_keys:
        if key not in data:
            continue
        val = data[key]
        if key == "monitor_interval_seconds":
            try:
                ival = int(val)
                if ival < 60 or ival > 3600:
                    return jsonify({"ok": False, "error": "Interval must be between 60 and 3600."}), 400
                set_setting(key, str(ival))
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "Invalid interval value."}), 400
        else:
            set_setting(key, "true" if bool(val) or str(val).lower() == "true" else "false")

    log_activity("INFO", "settings", "Application settings updated.")
    return jsonify({"ok": True})


@app.errorhandler(404)
def not_found(_err):
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": "Endpoint not found."}), 404
    return make_response(send_from_directory(".", "index.html"), 200)


if __name__ == "__main__":
    host = os.environ.get("APP_HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_ENV", "production").lower() == "development"
    app.run(host=host, port=port, debug=debug)
