"""
NetSentinel - Authentication, Rate Limiting & Access Security
Secures Dashboard and API endpoints per Section 14.10 & 14.14.
Every server startup generates a new unique SERVER_BOOT_ID.
"""

import hmac
import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Deque, Dict, Optional, Set
from fastapi import Depends, HTTPException, Header, status

from netsentinel.config.config import settings

# Unique server instance identifier generated on every process startup
SERVER_BOOT_ID: str = str(uuid.uuid4())
SERVER_STARTUP_TIME: float = time.time()

# In-memory registry of active session tokens for this server startup
_ACTIVE_SESSIONS: Set[str] = set()
_SESSION_LOCK = threading.Lock()


class LoginRateLimiter:
    """Thread-safe sliding-window rate limiter for operator authentication."""

    def __init__(self) -> None:
        self._attempts: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> Deque[float]:
        window = max(1, settings.login_window_seconds)
        dq = self._attempts[key]
        while dq and (now - dq[0]) > window:
            dq.popleft()
        return dq

    def is_blocked(self, client_key: str) -> bool:
        now = time.time()
        with self._lock:
            dq = self._prune(client_key, now)
            return len(dq) >= max(1, settings.login_max_attempts)

    def record_failure(self, client_key: str) -> int:
        now = time.time()
        with self._lock:
            dq = self._prune(client_key, now)
            dq.append(now)
            return len(dq)

    def reset(self, client_key: Optional[str] = None) -> None:
        with self._lock:
            if client_key is None:
                self._attempts.clear()
            else:
                self._attempts.pop(client_key, None)


login_rate_limiter = LoginRateLimiter()


def verify_operator_credentials(username: str, password: str) -> bool:
    """
    Constant-time verification of operator credentials against configured settings.
    Supports both plain username and work-email prefix (e.g. admin@company.com).
    """
    expected_user = settings.dashboard_username.strip().lower()
    expected_pass = settings.dashboard_password

    user_clean = (username or "").strip().lower()
    user_part = user_clean.split("@")[0] if "@" in user_clean else user_clean

    user_ok = (
        hmac.compare_digest(user_clean, expected_user)
        or hmac.compare_digest(user_part, expected_user)
    )
    pass_ok = hmac.compare_digest(password or "", expected_pass)
    return user_ok and pass_ok


def create_session_token(username: str = "admin") -> str:
    """
    Generates a secure, instance-bound session token for the authenticated operator.
    Invalidated automatically whenever the server restarts.
    """
    token = f"ns-{SERVER_BOOT_ID[:8]}-{uuid.uuid4().hex}"
    with _SESSION_LOCK:
        _ACTIVE_SESSIONS.add(token)
    return token


def revoke_session_token(token: str) -> bool:
    """Revokes a session token on operator logout."""
    if not token:
        return False
    clean = token.replace("Bearer ", "").strip()
    with _SESSION_LOCK:
        if clean in _ACTIVE_SESSIONS:
            _ACTIVE_SESSIONS.remove(clean)
            return True
    return False


def is_valid_session_token(token: Optional[str]) -> bool:
    """
    Validates whether the provided token belongs to an active session
    created during the current server startup instance.
    Static demo tokens are disabled when strict_auth is enabled.
    """
    if not token:
        return False
    clean = token.replace("Bearer ", "").strip()
    with _SESSION_LOCK:
        if clean in _ACTIVE_SESSIONS:
            return True
    if not settings.strict_auth:
        valid_static = {"netsentinel-admin-token-2026", settings.jwt_secret, "admin"}
        return clean in valid_static
    return False


def verify_api_token(authorization: Optional[str] = Header(None)) -> bool:
    """
    Validates Bearer token for administrative and mutating endpoints.
    When settings.strict_auth is True, unauthenticated requests are rejected with 401.
    """
    if not authorization:
        if settings.strict_auth:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. Provide a valid Bearer session token."
            )
        return True

    if is_valid_session_token(authorization):
        return True

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired session credentials. Every server startup requires a fresh sign in."
    )
