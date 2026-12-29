"""Authentication, User ID/Password management, and Phone/Email MFA delivery."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import time
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, Field

OTP_TTL_SECONDS = 300
MAX_OTP_ATTEMPTS = 5
TOKEN_TTL_SECONDS = 60 * 60 * 12  # 12 hours

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+?[1-9]\d{7,14}$")


class UserAccount(BaseModel):
    """Public representation of an authenticated AgentShield user."""

    user_id: str
    email: str
    phone: str
    role: str = "security_engineer"
    mfa_channel: str = "both"  # email | phone | both
    created_at: float


class RegisterPayload(BaseModel):
    """Registration input with User ID, Password, Email, and Phone."""

    user_id: str = Field(min_length=3, max_length=40)
    password: str = Field(min_length=8, max_length=128)
    email: str
    phone: str
    mfa_channel: str = Field(default="both", pattern="^(email|phone|both)$")


class LoginPayload(BaseModel):
    """Step 1 login input with User ID and Password."""

    user_id: str
    password: str
    mfa_channel: str | None = Field(default=None, pattern="^(email|phone|both)$")


class MfaVerifyPayload(BaseModel):
    """Step 2 MFA OTP verification input."""

    challenge_id: str
    email_code: str | None = None
    phone_code: str | None = None
    code: str | None = None


def _hash_secret(secret_value: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", secret_value.encode("utf-8"), salt, 120_000)
    return salt.hex(), digest.hex()


def _verify_secret(secret_value: str, salt_hex: str, expected_hex: str) -> bool:
    _, candidate_hex = _hash_secret(secret_value, salt_hex)
    return hmac.compare_digest(candidate_hex, expected_hex)


def mask_email(email: str) -> str:
    """Mask an email address for safe UI display."""
    local, _, domain = email.partition("@")
    if len(local) <= 2:
        masked = local[0] + "*"
    else:
        masked = local[:2] + "*" * max(2, len(local) - 2)
    return f"{masked}@{domain}"


def mask_phone(phone: str) -> str:
    """Mask a phone number keeping only prefix and last 4 digits."""
    if len(phone) <= 4:
        return "****"
    return f"{phone[:3]}{'*' * max(3, len(phone) - 7)}{phone[-4:]}"


class NotificationDispatcher:
    """Dispatches real Email (SMTP) and SMS (Twilio) OTPs with safe local-lab fallback."""

    def __init__(self) -> None:
        self.smtp_host = os.getenv("SMTP_HOST", "").strip()
        self.smtp_port = int(os.getenv("SMTP_PORT", "587"))
        self.smtp_user = os.getenv("SMTP_USER", "").strip()
        self.smtp_pass = os.getenv("SMTP_PASS", "").strip()
        self.smtp_from = os.getenv("SMTP_FROM", self.smtp_user or "security@agentshield.local").strip()

        self.twilio_sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
        self.twilio_token = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
        self.twilio_from = os.getenv("TWILIO_FROM_NUMBER", "").strip()

    def email_configured(self) -> bool:
        return bool(self.smtp_host and self.smtp_user and self.smtp_pass)

    def sms_configured(self) -> bool:
        return bool(self.twilio_sid and self.twilio_token and self.twilio_from)

    def send_email_otp(self, to_email: str, user_id: str, code: str) -> dict[str, Any]:
        """Send an OTP via SMTP if configured; otherwise return sandbox delivery metadata."""
        if not self.email_configured():
            return {
                "channel": "email",
                "target": mask_email(to_email),
                "mode": "local_sandbox",
                "delivered": False,
                "dev_preview_code": code,
                "note": "Set SMTP_HOST, SMTP_USER, SMTP_PASS to send live emails.",
            }

        msg = EmailMessage()
        msg["Subject"] = "AgentShield AI — Your MFA Verification Code"
        msg["From"] = self.smtp_from
        msg["To"] = to_email
        msg.set_content(
            f"AgentShield AI Security Verification\n\n"
            f"User ID: {user_id}\n"
            f"Verification Code: {code}\n"
            f"Expires in 5 minutes. Do not share this code."
        )
        with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as server:
            server.starttls()
            server.login(self.smtp_user, self.smtp_pass)
            server.send_message(msg)

        return {
            "channel": "email",
            "target": mask_email(to_email),
            "mode": "smtp_live",
            "delivered": True,
        }

    def send_sms_otp(self, to_phone: str, user_id: str, code: str) -> dict[str, Any]:
        """Send an OTP via Twilio REST API if configured; otherwise return sandbox metadata."""
        if not self.sms_configured():
            return {
                "channel": "phone",
                "target": mask_phone(to_phone),
                "mode": "local_sandbox",
                "delivered": False,
                "dev_preview_code": code,
                "note": "Set TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER for live SMS.",
            }

        url = f"https://api.twilio.com/2010-04-01/Accounts/{self.twilio_sid}/Messages.json"
        resp = httpx.post(
            url,
            data={
                "To": to_phone,
                "From": self.twilio_from,
                "Body": f"AgentShield AI ({user_id}) MFA code: {code}. Valid for 5 min.",
            },
            auth=(self.twilio_sid, self.twilio_token),
            timeout=10.0,
        )
        resp.raise_for_status()
        return {
            "channel": "phone",
            "target": mask_phone(to_phone),
            "mode": "twilio_live",
            "delivered": True,
        }


class AuthService:
    """SQLite-backed User ID + Password + Email/Phone MFA authentication service."""

    def __init__(
        self,
        db_path: str | Path = "agentshield_forensics.db",
        signing_secret: str | None = None,
        dispatcher: NotificationDispatcher | None = None,
    ) -> None:
        self.db_path = str(db_path)
        self._secret = (
            signing_secret
            or os.getenv("AGENTSHIELD_AUTH_SECRET", "").strip()
            or secrets.token_hex(32)
        ).encode("utf-8")
        self.dispatcher = dispatcher or NotificationDispatcher()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    phone TEXT NOT NULL,
                    password_salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    mfa_channel TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS mfa_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    email_salt TEXT,
                    email_hash TEXT,
                    phone_salt TEXT,
                    phone_hash TEXT,
                    expires_at REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    verified INTEGER NOT NULL DEFAULT 0
                );
                """
            )

    def get_user(self, user_id: str) -> UserAccount | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT user_id, email, phone, role, mfa_channel, created_at FROM users WHERE user_id = ?",
                (user_id.strip().lower(),),
            ).fetchone()
        if not row:
            return None
        return UserAccount(**dict(row))

    def register(self, payload: RegisterPayload) -> UserAccount:
        """Create a new operator account with User ID, hashed password, email, and phone."""
        uid = payload.user_id.strip().lower()
        email = payload.email.strip().lower()
        phone = re.sub(r"[\s\-()]", "", payload.phone.strip())

        if not re.match(r"^[a-z0-9_.-]{3,40}$", uid):
            raise ValueError("User ID must be 3-40 characters (letters, digits, ., _, -).")
        if not EMAIL_RE.match(email):
            raise ValueError("Please enter a valid email address.")
        if not PHONE_RE.match(phone):
            raise ValueError("Phone must include country code or 8-15 digits (e.g. +919876543210).")

        salt, pw_hash = _hash_secret(payload.password)
        now = time.time()
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO users (user_id, email, phone, password_salt, password_hash, role, mfa_channel, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (uid, email, phone, salt, pw_hash, "security_engineer", payload.mfa_channel, now),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("User ID or Email is already registered.") from exc

        return UserAccount(
            user_id=uid,
            email=email,
            phone=phone,
            role="security_engineer",
            mfa_channel=payload.mfa_channel,
            created_at=now,
        )

    def _issue_mfa_challenge(self, user: sqlite3.Row, channel: str) -> dict[str, Any]:
        challenge_id = f"mfa_{secrets.token_hex(12)}"
        expires_at = time.time() + OTP_TTL_SECONDS
        deliveries: list[dict[str, Any]] = []

        email_salt = email_hash = None
        phone_salt = phone_hash = None

        if channel in ("email", "both"):
            e_code = f"{secrets.randbelow(1_000_000):06d}"
            email_salt, email_hash = _hash_secret(e_code)
            deliveries.append(self.dispatcher.send_email_otp(user["email"], user["user_id"], e_code))

        if channel in ("phone", "both"):
            p_code = f"{secrets.randbelow(1_000_000):06d}"
            phone_salt, phone_hash = _hash_secret(p_code)
            deliveries.append(self.dispatcher.send_sms_otp(user["phone"], user["user_id"], p_code))

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO mfa_challenges (
                    challenge_id, user_id, channel, email_salt, email_hash,
                    phone_salt, phone_hash, expires_at, attempts, verified
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0)
                """,
                (
                    challenge_id,
                    user["user_id"],
                    channel,
                    email_salt,
                    email_hash,
                    phone_salt,
                    phone_hash,
                    expires_at,
                ),
            )

        return {
            "mfa_required": True,
            "challenge_id": challenge_id,
            "user_id": user["user_id"],
            "channel": channel,
            "expires_in_seconds": OTP_TTL_SECONDS,
            "deliveries": deliveries,
        }

    def start_login(self, payload: LoginPayload) -> dict[str, Any]:
        """Verify User ID + Password, then trigger Email/Phone MFA OTP challenge."""
        uid = payload.user_id.strip().lower()
        with self._connect() as conn:
            user = conn.execute("SELECT * FROM users WHERE user_id = ?", (uid,)).fetchone()

        if not user or not _verify_secret(payload.password, user["password_salt"], user["password_hash"]):
            raise PermissionError("Invalid User ID or password.")

        channel = payload.mfa_channel or user["mfa_channel"]
        return self._issue_mfa_challenge(user, channel)

    def resend_mfa(self, challenge_id: str) -> dict[str, Any]:
        """Invalidate prior challenge and issue fresh OTP codes."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM mfa_challenges WHERE challenge_id = ?", (challenge_id,)
            ).fetchone()
            if not row:
                raise ValueError("Unknown MFA challenge.")
            user = conn.execute("SELECT * FROM users WHERE user_id = ?", (row["user_id"],)).fetchone()
            conn.execute("DELETE FROM mfa_challenges WHERE challenge_id = ?", (challenge_id,))
        if not user:
            raise ValueError("Associated user not found.")
        return self._issue_mfa_challenge(user, row["channel"])

    def verify_mfa(self, payload: MfaVerifyPayload) -> dict[str, Any]:
        """Verify Email/Phone OTPs and mint an HMAC-signed session token."""
        with self._connect() as conn:
            ch = conn.execute(
                "SELECT * FROM mfa_challenges WHERE challenge_id = ?", (payload.challenge_id,)
            ).fetchone()
            if not ch:
                raise PermissionError("Invalid or unknown MFA challenge.")
            if ch["verified"]:
                raise PermissionError("MFA challenge was already used.")
            if time.time() > ch["expires_at"]:
                raise PermissionError("MFA code expired. Request a new code.")
            if ch["attempts"] >= MAX_OTP_ATTEMPTS:
                raise PermissionError("Too many failed MFA attempts. Challenge locked.")

            channel = ch["channel"]
            email_ok = True
            phone_ok = True

            if channel in ("email", "both"):
                candidate_e = (payload.email_code or payload.code or "").strip()
                email_ok = bool(candidate_e) and _verify_secret(
                    candidate_e, ch["email_salt"], ch["email_hash"]
                )
            if channel in ("phone", "both"):
                candidate_p = (payload.phone_code or payload.code or "").strip()
                phone_ok = bool(candidate_p) and _verify_secret(
                    candidate_p, ch["phone_salt"], ch["phone_hash"]
                )

            if not (email_ok and phone_ok):
                conn.execute(
                    "UPDATE mfa_challenges SET attempts = attempts + 1 WHERE challenge_id = ?",
                    (payload.challenge_id,),
                )
                conn.commit()
                remaining = MAX_OTP_ATTEMPTS - (ch["attempts"] + 1)
                raise PermissionError(f"Invalid MFA code(s). {remaining} attempt(s) remaining.")

            conn.execute(
                "UPDATE mfa_challenges SET verified = 1 WHERE challenge_id = ?",
                (payload.challenge_id,),
            )
            user_row = conn.execute(
                "SELECT user_id, email, phone, role, mfa_channel, created_at FROM users WHERE user_id = ?",
                (ch["user_id"],),
            ).fetchone()

        token = self._sign_token(user_row["user_id"], user_row["role"])
        return {
            "authenticated": True,
            "access_token": token,
            "token_type": "bearer",
            "expires_in_seconds": TOKEN_TTL_SECONDS,
            "user": {
                "user_id": user_row["user_id"],
                "email_masked": mask_email(user_row["email"]),
                "phone_masked": mask_phone(user_row["phone"]),
                "role": user_row["role"],
                "mfa_channel": user_row["mfa_channel"],
            },
        }

    def _sign_token(self, user_id: str, role: str) -> str:
        header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        claims = {
            "sub": user_id,
            "role": role,
            "iat": int(time.time()),
            "exp": int(time.time()) + TOKEN_TTL_SECONDS,
        }
        payload_b64 = (
            base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode())
            .decode()
            .rstrip("=")
        )
        signing_input = f"{header}.{payload_b64}".encode("utf-8")
        sig = base64.urlsafe_b64encode(hmac.new(self._secret, signing_input, hashlib.sha256).digest()).decode().rstrip("=")
        return f"{header}.{payload_b64}.{sig}"

    def verify_token(self, token: str) -> dict[str, Any]:
        """Validate HMAC-signed bearer token and return claims."""
        parts = token.split(".")
        if len(parts) != 3:
            raise PermissionError("Malformed access token.")
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")
        expected_sig = (
            base64.urlsafe_b64encode(hmac.new(self._secret, signing_input, hashlib.sha256).digest())
            .decode()
            .rstrip("=")
        )
        if not hmac.compare_digest(sig_b64, expected_sig):
            raise PermissionError("Invalid token signature.")

        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if int(claims.get("exp", 0)) < int(time.time()):
            raise PermissionError("Access token expired.")
        return claims

    def integration_status(self) -> dict[str, Any]:
        """Report whether live SMTP email and Twilio SMS providers are configured."""
        return {
            "email_provider": "smtp_live" if self.dispatcher.email_configured() else "local_sandbox",
            "phone_provider": "twilio_live" if self.dispatcher.sms_configured() else "local_sandbox",
            "otp_ttl_seconds": OTP_TTL_SECONDS,
            "max_attempts": MAX_OTP_ATTEMPTS,
        }
