"""Authentication, sessions and role-based access control.

Phase 6 deliberately uses only the Python standard library for the
security primitives: PBKDF2-HMAC-SHA256 password hashing, ``secrets``
for bearer tokens and salts, ``hashlib`` for stored token hashes, and
``hmac.compare_digest`` for constant-time comparisons.

Access modes
------------
* Authenticated: at least one user exists. A valid bearer session is
  required outside demo mode; roles are enforced on every endpoint.
* Demo: ``DEMO_MODE=true`` lets anonymous visitors use viewer
  (read-only) access. A logged-in analyst/admin can make changes.
* Local open: no users and demo mode off. This preserves the original
  single-user local workflow, but is not suitable for a public server.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .common import isoformat_utc

logger = logging.getLogger(__name__)

ROLES = ("admin", "analyst", "viewer")
ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 256
PBKDF2_ITERATIONS = 600_000
SESSION_TTL_HOURS = 12
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_LOCKOUT_SECONDS = 15 * 60
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")

# A real PBKDF2 record for a random-looking throwaway password. Login
# verifies against this when the username does not exist, so unknown
# users take roughly the same path as known users with a bad password.
_DUMMY_PASSWORD_HASH = (
    "pbkdf2_sha256$600000$"
    "AAAAAAAAAAAAAAAAAAAAAA==$"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)


class AuthError(ValueError):
    """Validation or account-management error with an HTTP status."""

    def __init__(self, message: str, status_code: int = 422):
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class Principal:
    """The effective caller after access-mode resolution."""

    user: dict | None
    role: str
    access_mode: str  # authenticated | demo | open_local
    authenticated: bool
    anonymous: bool = False
    token_hash: str | None = None

    def has_role(self, minimum: str) -> bool:
        return ROLE_RANK[self.role] >= ROLE_RANK[minimum]

    def to_dict(self, *, auth_enabled: bool, demo_mode: bool) -> dict:
        return {
            "authenticated": self.authenticated,
            "anonymous": self.anonymous,
            "user": self.user,
            "role": self.role,
            "access_mode": self.access_mode,
            "auth_enabled": auth_enabled,
            "demo_mode": demo_mode,
            "can_mutate": self.has_role("analyst"),
            "is_admin": bool(self.authenticated and self.role == "admin"),
        }


def hash_password(password: str) -> str:
    """Hash *password* with PBKDF2-HMAC-SHA256 and a fresh 16-byte salt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return "$".join(
        (
            "pbkdf2_sha256",
            str(PBKDF2_ITERATIONS),
            base64.b64encode(salt).decode("ascii"),
            base64.b64encode(digest).decode("ascii"),
        )
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored PBKDF2 record in constant time."""
    try:
        algorithm, iterations_raw, salt_raw, digest_raw = stored_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iterations_raw)
        if iterations <= 0 or iterations > 5_000_000:
            return False
        salt = base64.b64decode(salt_raw, validate=True)
        expected = base64.b64decode(digest_raw, validate=True)
    except (ValueError, TypeError):
        return False
    actual = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(actual, expected)


def validate_username(username: str) -> str:
    username = username.strip()
    if not _USERNAME_RE.fullmatch(username):
        raise AuthError(
            "Username must be 3-64 characters and use letters, numbers, "
            "dots, underscores or hyphens"
        )
    return username


def validate_password(password: str) -> None:
    if len(password) < PASSWORD_MIN_LENGTH:
        raise AuthError(
            f"Password must be at least {PASSWORD_MIN_LENGTH} characters long"
        )
    if len(password) > PASSWORD_MAX_LENGTH:
        raise AuthError(
            f"Password must be at most {PASSWORD_MAX_LENGTH} characters long"
        )


def validate_role(role: str) -> str:
    role = role.strip().lower()
    if role not in ROLES:
        raise AuthError("Role must be admin, analyst or viewer")
    return role


class AuthService:
    """Users, bearer sessions and login throttling over the app database."""

    def __init__(self, connection: sqlite3.Connection, *, demo_mode: bool):
        self._conn = connection
        self.demo_mode = demo_mode
        self._lock = threading.Lock()
        self.max_login_failures = LOGIN_MAX_FAILURES
        self.login_window_seconds = LOGIN_WINDOW_SECONDS
        self.login_lockout_seconds = LOGIN_LOCKOUT_SECONDS
        self._login_failures: dict[str, list[float]] = {}
        self._login_locked_until: dict[str, float] = {}
        self._bootstrap_admin()
        if not self.auth_enabled and not self.demo_mode:
            logger.warning(
                "Authentication is disabled: no users exist and DEMO_MODE "
                "is off. This local open mode must not be exposed publicly; "
                "set ADMIN_USERNAME and ADMIN_PASSWORD to bootstrap an admin."
            )

    # -- state / bootstrap --------------------------------------------------

    @property
    def auth_enabled(self) -> bool:
        row = self._conn.execute("SELECT COUNT(*) FROM users").fetchone()
        return bool(row and row[0])

    @property
    def access_mode(self) -> str:
        if self.demo_mode:
            return "demo"
        if self.auth_enabled:
            return "authenticated"
        return "open_local"

    def _bootstrap_admin(self) -> None:
        if self.auth_enabled:
            return
        username = os.environ.get("ADMIN_USERNAME", "").strip()
        password = os.environ.get("ADMIN_PASSWORD", "")
        if not username and not password:
            return
        if not username or not password:
            logger.warning(
                "ADMIN_USERNAME and ADMIN_PASSWORD must both be set to "
                "bootstrap the first admin; ignoring incomplete config."
            )
            return
        try:
            self.create_user(username, password, "admin")
        except AuthError as exc:
            logger.warning("Could not bootstrap admin user: %s", exc)
            return
        logger.info("Bootstrapped admin user '%s' from environment", username)

    # -- users ---------------------------------------------------------------

    @staticmethod
    def _user_to_dict(row: sqlite3.Row) -> dict:
        return {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
            "is_active": bool(row["is_active"]),
            "created_at": row["created_at"],
        }

    def list_users(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT id, username, role, is_active, created_at "
            "FROM users ORDER BY id"
        ).fetchall()
        return [self._user_to_dict(row) for row in rows]

    def get_user(self, user_id: int) -> dict | None:
        row = self._conn.execute(
            "SELECT id, username, role, is_active, created_at "
            "FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        return self._user_to_dict(row) if row else None

    def create_user(self, username: str, password: str, role: str) -> dict:
        username = validate_username(username)
        validate_password(password)
        role = validate_role(role)
        try:
            cursor = self._conn.execute(
                """
                INSERT INTO users
                    (username, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, 1, ?)
                """,
                (
                    username,
                    hash_password(password),
                    role,
                    isoformat_utc(datetime.now(timezone.utc)),
                ),
            )
            self._conn.commit()
        except sqlite3.IntegrityError as exc:
            raise AuthError(
                f"A user named '{username}' already exists", status_code=409
            ) from exc
        return self.get_user(cursor.lastrowid)

    def _active_admin_count(self) -> int:
        return self._conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
        ).fetchone()[0]

    def update_user(
        self,
        actor: Principal,
        user_id: int,
        *,
        role: str | None = None,
        is_active: bool | None = None,
        password: str | None = None,
    ) -> dict:
        target = self.get_user(user_id)
        if target is None:
            raise AuthError("User not found", status_code=404)
        new_role = validate_role(role) if role is not None else target["role"]
        new_active = target["is_active"] if is_active is None else is_active

        if actor.user and actor.user["id"] == user_id:
            if new_role != target["role"]:
                raise AuthError(
                    "You cannot change your own role", status_code=409
                )
            if not new_active:
                raise AuthError(
                    "You cannot deactivate your own account", status_code=409
                )
        if (
            target["role"] == "admin"
            and target["is_active"]
            and (new_role != "admin" or not new_active)
            and self._active_admin_count() <= 1
        ):
            raise AuthError(
                "Cannot demote or deactivate the last active admin",
                status_code=409,
            )
        if password is not None:
            validate_password(password)

        self._conn.execute(
            "UPDATE users SET role = ?, is_active = ? WHERE id = ?",
            (new_role, 1 if new_active else 0, user_id),
        )
        if password is not None:
            self._conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (hash_password(password), user_id),
            )
            self._conn.execute(
                "DELETE FROM sessions WHERE user_id = ?", (user_id,)
            )
        elif not new_active:
            self._conn.execute(
                "DELETE FROM sessions WHERE user_id = ?", (user_id,)
            )
        self._conn.commit()
        return self.get_user(user_id)

    def delete_user(self, actor: Principal, user_id: int) -> dict:
        target = self.get_user(user_id)
        if target is None:
            raise AuthError("User not found", status_code=404)
        if actor.user and actor.user["id"] == user_id:
            raise AuthError("You cannot delete your own account", status_code=409)
        if (
            target["role"] == "admin"
            and target["is_active"]
            and self._active_admin_count() <= 1
        ):
            raise AuthError("Cannot delete the last active admin", status_code=409)
        self._conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        self._conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        self._conn.commit()
        return {"deleted_user_id": user_id}

    # -- sessions --------------------------------------------------------------

    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _create_session(self, user_id: int) -> tuple[str, str]:
        token = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(hours=SESSION_TTL_HOURS)
        self._conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                self._token_hash(token),
                user_id,
                isoformat_utc(now),
                isoformat_utc(expires),
            ),
        )
        self._conn.commit()
        return token, isoformat_utc(expires)

    def principal_for_token(self, token: str | None) -> Principal | None:
        """Return the principal for a bearer token, or None if invalid."""
        if not token:
            return None
        token_hash = self._token_hash(token)
        row = self._conn.execute(
            """
            SELECT s.token_hash, s.expires_at,
                   u.id, u.username, u.role, u.is_active, u.created_at
            FROM sessions s JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if row is None or not hmac.compare_digest(row["token_hash"], token_hash):
            return None
        try:
            expires = datetime.fromisoformat(row["expires_at"])
        except ValueError:
            expires = datetime.min.replace(tzinfo=timezone.utc)
        if expires <= datetime.now(timezone.utc) or not row["is_active"]:
            self._conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?", (token_hash,)
            )
            self._conn.commit()
            return None
        return Principal(
            user=self._user_to_dict(row),
            role=row["role"],
            access_mode=self.access_mode,
            authenticated=True,
            token_hash=token_hash,
        )

    def anonymous_principal(self) -> Principal:
        if self.demo_mode:
            return Principal(
                user=None,
                role="viewer",
                access_mode="demo",
                authenticated=False,
                anonymous=True,
            )
        # Local open mode intentionally preserves the pre-auth workflow.
        return Principal(
            user=None,
            role="admin",
            access_mode="open_local",
            authenticated=False,
            anonymous=True,
        )

    def logout(self, principal: Principal) -> None:
        if principal.token_hash:
            self._conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (principal.token_hash,),
            )
            self._conn.commit()

    # -- login / password -------------------------------------------------------

    def _check_login_throttle(self, client_ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            locked_until = self._login_locked_until.get(client_ip, 0)
            if locked_until > now:
                retry = max(1, int(locked_until - now + 0.999))
                raise AuthError(
                    f"Too many failed login attempts. Try again in {retry} seconds.",
                    status_code=429,
                )
            if locked_until:
                self._login_locked_until.pop(client_ip, None)
                self._login_failures.pop(client_ip, None)

    def _record_login_failure(self, client_ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            failures = [
                ts
                for ts in self._login_failures.get(client_ip, [])
                if now - ts < self.login_window_seconds
            ]
            failures.append(now)
            self._login_failures[client_ip] = failures
            if len(failures) >= self.max_login_failures:
                self._login_locked_until[client_ip] = (
                    now + self.login_lockout_seconds
                )

    def _clear_login_failures(self, client_ip: str) -> None:
        with self._lock:
            self._login_failures.pop(client_ip, None)
            self._login_locked_until.pop(client_ip, None)

    def login(self, username: str, password: str, client_ip: str) -> dict:
        self._check_login_throttle(client_ip)
        row = self._conn.execute(
            """
            SELECT id, username, password_hash, role, is_active, created_at
            FROM users WHERE username = ? COLLATE NOCASE
            """,
            (username.strip(),),
        ).fetchone()
        stored_hash = row["password_hash"] if row else _DUMMY_PASSWORD_HASH
        password_ok = verify_password(password, stored_hash)
        if row is None or not row["is_active"] or not password_ok:
            self._record_login_failure(client_ip)
            # Deliberately identical for unknown user, inactive user and
            # wrong password.
            raise AuthError("Invalid username or password", status_code=401)
        self._clear_login_failures(client_ip)
        token, expires_at = self._create_session(row["id"])
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_at": expires_at,
            "user": self._user_to_dict(row),
        }

    def change_password(
        self, principal: Principal, current_password: str, new_password: str
    ) -> dict:
        if not principal.authenticated or principal.user is None:
            raise AuthError("Authentication required", status_code=401)
        validate_password(new_password)
        row = self._conn.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (principal.user["id"],),
        ).fetchone()
        if row is None or not verify_password(
            current_password, row["password_hash"]
        ):
            raise AuthError("Current password is incorrect", status_code=401)
        self._conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(new_password), principal.user["id"]),
        )
        # Keep the current session; revoke every other session.
        self._conn.execute(
            "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
            (principal.user["id"], principal.token_hash),
        )
        self._conn.commit()
        return {"password_changed": True}
