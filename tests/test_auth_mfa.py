"""Unit tests for User ID, Password, Email/Phone MFA, lockouts, and token security."""

from pathlib import Path

import pytest

from agentshield.auth import (
    MAX_OTP_ATTEMPTS,
    AuthService,
    LoginPayload,
    MfaVerifyPayload,
    RegisterPayload,
)


def test_register_login_and_dual_channel_mfa(tmp_path: Path) -> None:
    auth = AuthService(db_path=tmp_path / "auth.db")
    user = auth.register(
        RegisterPayload(
            user_id="alice.sec",
            password="MySecurePassword99",
            email="alice@example.com",
            phone="+919811122233",
            mfa_channel="both",
        )
    )
    assert user.user_id == "alice.sec"

    # Wrong password rejected
    with pytest.raises(PermissionError):
        auth.start_login(LoginPayload(user_id="alice.sec", password="WrongPassword"))

    # Valid password issues dual-channel OTPs
    challenge = auth.start_login(LoginPayload(user_id="alice.sec", password="MySecurePassword99"))
    assert challenge["channel"] == "both"
    codes = {d["channel"]: d["dev_preview_code"] for d in challenge["deliveries"]}

    session = auth.verify_mfa(
        MfaVerifyPayload(
            challenge_id=challenge["challenge_id"],
            email_code=codes["email"],
            phone_code=codes["phone"],
        )
    )
    assert session["authenticated"] is True
    claims = auth.verify_token(session["access_token"])
    assert claims["sub"] == "alice.sec"

    # Tampered token rejected
    with pytest.raises(PermissionError):
        auth.verify_token(session["access_token"] + "tamper")


def test_mfa_lockout_and_resend(tmp_path: Path) -> None:
    auth = AuthService(db_path=tmp_path / "auth_lock.db")
    auth.register(
        RegisterPayload(
            user_id="bob.soc",
            password="AnotherPassword88",
            email="bob@example.com",
            phone="+919822233344",
            mfa_channel="phone",
        )
    )
    ch = auth.start_login(LoginPayload(user_id="bob.soc", password="AnotherPassword88"))

    for _ in range(MAX_OTP_ATTEMPTS):
        with pytest.raises(PermissionError):
            auth.verify_mfa(MfaVerifyPayload(challenge_id=ch["challenge_id"], phone_code="000000"))

    with pytest.raises(PermissionError, match="locked"):
        auth.verify_mfa(MfaVerifyPayload(challenge_id=ch["challenge_id"], phone_code="000000"))

    # Resend issues fresh challenge
    fresh = auth.resend_mfa(ch["challenge_id"])
    code = fresh["deliveries"][0]["dev_preview_code"]
    verified = auth.verify_mfa(MfaVerifyPayload(challenge_id=fresh["challenge_id"], phone_code=code))
    assert verified["authenticated"] is True
