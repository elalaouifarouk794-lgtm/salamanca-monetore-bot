import hashlib
import os
import smtplib
from email.message import EmailMessage
from typing import Dict, Optional, Tuple

from database import get_connection, utc_now_iso


def get_smtp_config() -> Dict[str, object]:
    host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
    port_raw = os.environ.get("SMTP_PORT", "587").strip()
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASSWORD", "").strip()
    default_to = os.environ.get("EMAIL_TO", "elalaouifarouk794@gmail.com").strip()

    try:
        port = int(port_raw)
    except ValueError:
        port = 587

    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "default_to": default_to,
        "configured": bool(host and port and user and password),
    }


def _already_notified(dedupe_key: str) -> bool:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id FROM notification_history WHERE dedupe_key = ? AND status = 'sent' LIMIT 1",
            (dedupe_key,),
        ).fetchone()
        return row is not None


def _record_notification(
    event_type: str,
    recipient: str,
    subject: str,
    status: str,
    dedupe_key: str,
    error_detail: str = "",
) -> None:
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO notification_history (
                sent_at, event_type, recipient, subject, status, dedupe_key, error_detail
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (utc_now_iso(), event_type, recipient, subject, status, dedupe_key, error_detail[:500]),
        )


def send_email(
    event_type: str,
    subject: str,
    body: str,
    recipient: Optional[str] = None,
    dedupe_key: Optional[str] = None,
    prevent_duplicates: bool = True,
) -> Tuple[bool, str]:
    cfg = get_smtp_config()
    to_addr = (recipient or str(cfg["default_to"])).strip()

    if not to_addr:
        return False, "No recipient email configured."

    key = dedupe_key or hashlib.sha256(f"{event_type}:{to_addr}:{subject}".encode("utf-8")).hexdigest()[:24]

    if prevent_duplicates and _already_notified(key):
        return False, "Duplicate notification suppressed."

    if not cfg["configured"]:
        err = "SMTP credentials are not configured in environment variables."
        _record_notification(event_type, to_addr, subject, "skipped", key, err)
        return False, err

    msg = EmailMessage()
    msg["From"] = str(cfg["user"])
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg.set_content(body)

    try:
        host = str(cfg["host"])
        port = int(cfg["port"])
        username = str(cfg["user"])
        password = str(cfg["password"])

        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=20) as server:
                server.login(username, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=20) as server:
                server.ehlo()
                server.starttls()
                server.ehlo()
                server.login(username, password)
                server.send_message(msg)

        _record_notification(event_type, to_addr, subject, "sent", key, "")
        return True, f"Notification sent to {to_addr}."
    except Exception as exc:
        err_msg = f"SMTP error: {type(exc).__name__}: {exc}"
        _record_notification(event_type, to_addr, subject, "failed", key, err_msg)
        return False, err_msg


def send_test_email(recipient: Optional[str] = None) -> Tuple[bool, str]:
    subject = "[Salamanca Cita Monitor AI] Test Email Notification"
    body = (
        "This is a test email from Salamanca Cita Monitor AI.\n"
        "Target procedure: POLICIA - TOMA DE HUELLAS (Salamanca)\n"
        "Official portal: https://sede.administracionespublicas.gob.es/icpplus/index.html\n"
        "No appointment availability or booking is implied by this test."
    )
    return send_email(
        event_type="test_email",
        subject=subject,
        body=body,
        recipient=recipient,
        prevent_duplicates=False,
    )


def send_availability_notification(summary: str, fingerprint_hash: str, recipient: Optional[str] = None) -> Tuple[bool, str]:
    subject = "[Salamanca Cita Monitor AI] Portal Status / Availability Update"
    body = (
        "An official portal check recorded a status update for Salamanca (TOMA DE HUELLAS).\n\n"
        f"Summary: {summary}\n"
        "Portal: https://sede.administracionespublicas.gob.es/icpplus/index.html\n"
        "Please open the portal manually to verify slots and complete any verification steps."
    )
    return send_email(
        event_type="availability_alert",
        subject=subject,
        body=body,
        recipient=recipient,
        dedupe_key=f"avail:{fingerprint_hash}",
        prevent_duplicates=True,
    )


def send_manual_verification_notification(detail: str, recipient: Optional[str] = None) -> Tuple[bool, str]:
    subject = "[Salamanca Cita Monitor AI] Manual Verification Required"
    body = (
        "The official portal requested human/security verification or queue interaction.\n"
        "Automated bypass is disabled by design.\n\n"
        f"Details: {detail}\n"
        "Portal: https://sede.administracionespublicas.gob.es/icpplus/index.html"
    )
    return send_email(
        event_type="manual_verification",
        subject=subject,
        body=body,
        recipient=recipient,
        dedupe_key=f"verify:{hashlib.sha256(detail.encode('utf-8')).hexdigest()[:16]}",
        prevent_duplicates=True,
    )


def send_booking_confirmation_notification(
    confirmation_ref: str,
    applicant_name: str,
    appointment_date: str,
    appointment_time: str,
    office_location: str,
    recipient: Optional[str] = None,
) -> Tuple[bool, str]:
    subject = f"[Salamanca Cita Monitor AI] Verified Booking Confirmation ({confirmation_ref})"
    body = (
        "An applicant-approved official booking confirmation has been recorded.\n\n"
        f"Applicant: {applicant_name}\n"
        "Procedure: POLICIA - TOMA DE HUELLAS (Salamanca)\n"
        f"Office: {office_location}\n"
        f"Date: {appointment_date}\n"
        f"Time: {appointment_time}\n"
        f"Confirmation Reference: {confirmation_ref}\n"
    )
    return send_email(
        event_type="booking_confirmation",
        subject=subject,
        body=body,
        recipient=recipient,
        dedupe_key=f"confirm:{confirmation_ref}",
        prevent_duplicates=True,
    )
