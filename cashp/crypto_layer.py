"""
CASHP — Context-Aware Secure Handover Protocol
Component 3: Cryptographic Session Continuity Module

Colorado Technical University
DCS Cybersecurity & Information Assurance
Sabastian EL-Mensah | Student ID: 30721436

Version : 0.2.0-dev (Sprint 3 hardening, Nov 2026; baseline v0.1.0 July 2026)
Module  : crypto_layer.py

Description
-----------
Maintains authentication state across Li-Fi / Wi-Fi vertical handovers
via HMAC-SHA-256 pre-generated bridge tokens. Eliminates the transient
authentication gap during optical-to-RF domain transitions.

Key design decisions
--------------------
Algorithm     : HMAC-SHA-256 (selected via IBM Research PQC case study
                comparison vs Ascon-128 / NIST SP 800-232; HMAC-SHA-256
                provides adequate security with lower computational
                overhead in constrained handover contexts).
TTL tiers     :   120 s — HIGH security   (DoD SCIF-equivalent)
                  300 s — MEDIUM security  (enterprise standard)
                  600 s — LOW security     (general enterprise)
Grace period  : 3 seconds — bridge token remains valid for 3 s after
                prior credential expiry to guarantee session continuity
                during the handover transition window.
Key rotation  : Mandatory on every handover event (HANDOVER_ACTIVE and
                RETURN_TO_LIFI transitions). Rotation events are appended
                to a tamper-evident audit log (NIST SP 800-53 CM-6).
PQC pathway   : Ascon-128 (NIST SP 800-232) documented as the post-v1.0
                migration target once NIST finalises SP 800-232.

References
----------
Crowder (2020) — Continuous authentication — session TTL benchmarks
IBM Research (2024) — Post-quantum cryptography case study, IBM Safe
IEEE Computer Society (2023) — 802.11 Fast Transition session key lifetimes
NIST (2020) — SP 800-53 Rev. 5 — tamper-evident audit requirements
NIST (2023) — SP 800-232 draft — Ascon-128 lightweight cryptography
Turnip et al. (2026) — PQC threat landscape for authentication
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional


# ─── Enumerations ─────────────────────────────────────────────────────────────

class SecurityLevel(Enum):
    HIGH   = "HIGH"    # TTL = 120 s
    MEDIUM = "MEDIUM"  # TTL = 300 s
    LOW    = "LOW"     # TTL = 600 s


class TokenState(Enum):
    VALID    = "VALID"
    EXPIRED  = "EXPIRED"
    REVOKED  = "REVOKED"
    GRACE    = "GRACE"    # within 3-second grace window


class SessionState(Enum):
    LIFI_ACTIVE     = "LIFI_ACTIVE"
    TRANSITIONING   = "TRANSITIONING"
    WIFI_ACTIVE     = "WIFI_ACTIVE"
    REVOKED         = "REVOKED"


# ─── TTL configuration ────────────────────────────────────────────────────────

TTL_BY_SECURITY = {
    SecurityLevel.HIGH:   120,   # DoD SCIF-equivalent
    SecurityLevel.MEDIUM: 300,   # Enterprise standard
    SecurityLevel.LOW:    600,   # General enterprise
}

GRACE_PERIOD_S = 3   # seconds — bridge token overlap window


# ─── Token data structure ─────────────────────────────────────────────────────

@dataclass
class SessionToken:
    """
    HMAC-SHA-256 bridge token for cross-domain session continuity.

    The token encodes: session_id, device_id, network_type, issued_at,
    expires_at, and a nonce — all signed with a session-specific key.
    """
    token_id:       str
    session_id:     str
    device_id:      str
    network_type:   str           # "lifi" | "wifi"
    issued_at:      float
    expires_at:     float
    nonce:          str
    hmac_signature: str
    security_level: SecurityLevel
    state:          TokenState = TokenState.VALID

    @property
    def is_valid(self) -> bool:
        now = time.time()
        if self.state == TokenState.REVOKED:
            return False
        if now <= self.expires_at:
            return True
        if now <= self.expires_at + GRACE_PERIOD_S:
            return True   # within grace window
        return False

    @property
    def grace_active(self) -> bool:
        now = time.time()
        return self.expires_at < now <= self.expires_at + GRACE_PERIOD_S

    @property
    def ttl_remaining_s(self) -> float:
        return max(0.0, self.expires_at - time.time())


# ─── Audit log entry ──────────────────────────────────────────────────────────

@dataclass
class AuditEntry:
    """
    Tamper-evident audit log record (NIST SP 800-53 CM-6).
    Each entry is chained to the previous via hash linkage.
    """
    timestamp:  float
    event_type: str      # ISSUE | ROTATE | VALIDATE | REVOKE | EXPIRE
    session_id: str
    token_id:   str
    network:    str
    outcome:    str
    detail:     str
    prev_hash:  str      # SHA-256 of prior entry JSON — chain integrity
    entry_hash: str = ""

    def compute_hash(self) -> str:
        payload = json.dumps({
            "ts":       self.timestamp,
            "event":    self.event_type,
            "session":  self.session_id,
            "token":    self.token_id,
            "network":  self.network,
            "outcome":  self.outcome,
            "detail":   self.detail,
            "prev":     self.prev_hash,
        }, sort_keys=True)
        return hashlib.sha256(payload.encode()).hexdigest()


# ─── Crypto Layer ─────────────────────────────────────────────────────────────

class CASHPCryptoLayer:
    """
    CASHP Component 3: Cryptographic Session Continuity Module

    Generates, validates, and rotates HMAC-SHA-256 bridge tokens to
    maintain authenticated session state across handover events.

    Parameters
    ----------
    master_key : bytes | None
        32-byte master key. If None, a cryptographically random key is
        generated automatically. In production, this would be injected
        by the key management infrastructure (NIST SP 800-57).
    """

    def __init__(self, master_key: Optional[bytes] = None) -> None:
        self._master_key: bytes = master_key or secrets.token_bytes(32)
        self._session_keys: dict[str, bytes] = {}     # session_id → derived key
        self._tokens:       dict[str, SessionToken] = {}  # token_id → token
        self._sessions:     dict[str, SessionState] = {}  # session_id → state
        self._audit_log:    list[AuditEntry] = []
        self._last_hash:    str = "GENESIS"
        # Sprint 3 (CL-016): one re-entrant lock serialises every state change and every
        # audit append, so concurrent handovers cannot corrupt the token registry or the
        # hash chain (fixes D1 chain corruption and D2 "dictionary changed size" crash).
        self._lock = threading.RLock()

    @staticmethod
    def _canonical(tok: SessionToken) -> str:
        return (f"{tok.token_id}:{tok.session_id}:{tok.device_id}:{tok.network_type}:"
                f"{tok.issued_at:.6f}:{tok.expires_at:.6f}:{tok.nonce}")

    # ── Key management ────────────────────────────────────────────────────

    def register_session(
        self,
        session_id:     str,
        device_id:      str,
        security_level: SecurityLevel = SecurityLevel.MEDIUM,
    ) -> bytes:
        """
        Derive and store a session-specific key via HKDF-like construction.
        Returns the derived key (for testing — not exposed in production).
        """
        # Derive session key: HMAC-SHA-256(master_key, session_id || device_id)
        context = f"{session_id}:{device_id}".encode()
        derived = hmac.new(self._master_key, context, hashlib.sha256).digest()
        with self._lock:
            self._session_keys[session_id] = derived
            self._sessions[session_id] = SessionState.LIFI_ACTIVE
        return derived

    def _get_session_key(self, session_id: str) -> bytes:
        if session_id not in self._session_keys:
            raise KeyError(f"Session '{session_id}' not registered.")
        return self._session_keys[session_id]

    # ── Token lifecycle ───────────────────────────────────────────────────

    def issue_token(
        self,
        session_id:     str,
        device_id:      str,
        network_type:   str,
        security_level: SecurityLevel = SecurityLevel.MEDIUM,
    ) -> SessionToken:
        """
        Issue a new HMAC-SHA-256 bridge token for the specified network.

        The token TTL is determined by the security classification:
            HIGH   → 120 s
            MEDIUM → 300 s
            LOW    → 600 s

        Parameters
        ----------
        session_id     : str           — unique session identifier
        device_id      : str           — authenticating device
        network_type   : str           — "lifi" | "wifi"
        security_level : SecurityLevel — determines TTL tier

        Returns
        -------
        SessionToken
        """
        with self._lock:
            return self._issue_token_locked(session_id, device_id, network_type, security_level)

    def _issue_token_locked(self, session_id, device_id, network_type, security_level) -> SessionToken:
        # Sprint 3 (S3-X2 / D5): a revoked session stays revoked until it is re-registered.
        if self._sessions.get(session_id) == SessionState.REVOKED:
            raise PermissionError(f"Session '{session_id}' is revoked; re-register before issuing tokens.")
        key      = self._get_session_key(session_id)
        nonce    = secrets.token_hex(16)
        issued   = time.time()
        ttl      = TTL_BY_SECURITY[security_level]
        expires  = issued + ttl
        token_id = secrets.token_hex(8)

        # HMAC-SHA-256 signature over canonical token fields
        message = f"{token_id}:{session_id}:{device_id}:{network_type}:{issued:.6f}:{expires:.6f}:{nonce}"
        signature = hmac.new(key, message.encode(), hashlib.sha256).hexdigest()

        token = SessionToken(
            token_id=token_id,
            session_id=session_id,
            device_id=device_id,
            network_type=network_type,
            issued_at=issued,
            expires_at=expires,
            nonce=nonce,
            hmac_signature=signature,
            security_level=security_level,
            state=TokenState.VALID,
        )
        self._tokens[token_id] = token
        self._log("ISSUE", session_id, token_id, network_type, "OK",
                  f"TTL={ttl}s security={security_level.value}")
        return token

    def validate_token(
        self,
        token: SessionToken,
        expected_network: str,
        expected_session: str,
    ) -> tuple[bool, str]:
        """
        Validate an existing token.

        Checks in order:
        1. Token exists in registry
        2. Session ID matches
        3. Network type matches expected network
        4. HMAC signature is intact
        5. Token is not revoked
        6. Token is within valid window (including 3-second grace period)

        Returns
        -------
        (valid: bool, reason: str)

        Sprint 3 changes: (a) the PRESENTED token's fields and signature are verified against
        the issued record, not just looked up by token_id (fixes D4 / S3-X1); (b) revocation is
        checked before the HMAC, so rotated-out tokens are reported as revoked rather than as
        tampered (fixes D3 / CL-018); (c) the whole check runs under the layer lock (CL-016).
        """
        with self._lock:
            return self._validate_token_locked(token, expected_network, expected_session)

    def _validate_token_locked(self, token, expected_network, expected_session):
        # Registry check
        if token.token_id not in self._tokens:
            self._log("VALIDATE", expected_session, token.token_id,
                      expected_network, "FAIL", "Token not in registry")
            return False, "Token not in registry"

        stored = self._tokens[token.token_id]

        # Session match
        if stored.session_id != expected_session:
            self._log("VALIDATE", expected_session, token.token_id,
                      expected_network, "FAIL", "Session ID mismatch")
            return False, "Session ID mismatch"

        # Network match
        if stored.network_type != expected_network:
            self._log("VALIDATE", expected_session, token.token_id,
                      expected_network, "FAIL",
                      f"Network mismatch: got {stored.network_type}, expected {expected_network}")
            return False, f"Network mismatch: token is for {stored.network_type}"

        # Revocation check (before HMAC: a rotated-out token no longer matches the new key,
        # and must be reported as revoked, not as tampered)
        if stored.state == TokenState.REVOKED or \
                self._sessions.get(expected_session) == SessionState.REVOKED:
            self._log("VALIDATE", expected_session, token.token_id,
                      expected_network, "FAIL", "Token revoked")
            return False, "Token has been revoked"

        # Presented-token integrity: every field must match the issued record and the
        # presented signature must match it (constant-time comparison)
        if self._canonical(token) != self._canonical(stored) or \
                not hmac.compare_digest(token.hmac_signature, stored.hmac_signature):
            self._log("VALIDATE", expected_session, token.token_id,
                      expected_network, "FAIL", "Presented token does not match issued token")
            return False, "HMAC signature invalid — token tampered"

        # HMAC integrity verification against the current session key
        key = self._get_session_key(expected_session)
        expected_sig = hmac.new(key, self._canonical(stored).encode(), hashlib.sha256).hexdigest()

        if not hmac.compare_digest(stored.hmac_signature, expected_sig):
            self._log("VALIDATE", expected_session, token.token_id,
                      expected_network, "FAIL", "HMAC signature invalid")
            return False, "HMAC signature invalid — token tampered"

        # Temporal validity (including grace period)
        now = time.time()
        if now <= stored.expires_at:
            outcome = "OK"
            reason = f"Valid — {stored.ttl_remaining_s:.1f}s remaining"
        elif now <= stored.expires_at + GRACE_PERIOD_S:
            outcome = "GRACE"
            remaining = (stored.expires_at + GRACE_PERIOD_S) - now
            reason = f"GRACE PERIOD — {remaining:.1f}s grace remaining"
            stored.state = TokenState.GRACE
        else:
            self._log("VALIDATE", expected_session, token.token_id,
                      expected_network, "FAIL", "Token expired")
            stored.state = TokenState.EXPIRED
            return False, "Token expired"

        self._log("VALIDATE", expected_session, token.token_id,
                  expected_network, outcome, reason)
        return True, reason

    def rotate_key(
        self,
        session_id:     str,
        device_id:      str,
        old_token:      SessionToken,
        new_network:    str,
        security_level: SecurityLevel = SecurityLevel.MEDIUM,
    ) -> tuple[SessionToken, bytes]:
        """
        Rotate the session key and issue a new bridge token.

        Rotation procedure:
        1. Derive new session key via HMAC-SHA-256(old_key || nonce)
        2. Revoke all prior tokens for this session
        3. Issue new bridge token for target network
        4. Log rotation event to tamper-evident audit trail

        This is called on every HANDOVER_ACTIVE and RETURN_TO_LIFI
        state transition (mandatory per CASHP design spec).

        Returns
        -------
        (new_token: SessionToken, new_key: bytes)
        """
        with self._lock:
            return self._rotate_key_locked(session_id, device_id, old_token, new_network, security_level)

    def _rotate_key_locked(self, session_id, device_id, old_token, new_network, security_level):
        if self._sessions.get(session_id) == SessionState.REVOKED:
            raise PermissionError(f"Session '{session_id}' is revoked; re-register before rotating.")
        old_key = self._get_session_key(session_id)
        rotation_nonce = secrets.token_bytes(16)

        # New key: HMAC-SHA-256(old_key, "ROTATE:" || device_id || nonce)
        context = b"ROTATE:" + device_id.encode() + rotation_nonce
        new_key = hmac.new(old_key, context, hashlib.sha256).digest()
        self._session_keys[session_id] = new_key

        # Revoke all prior tokens for this session
        revoked = []
        for tid, tok in list(self._tokens.items()):
            if tok.session_id == session_id and tok.state not in (
                TokenState.REVOKED, TokenState.EXPIRED
            ):
                tok.state = TokenState.REVOKED
                revoked.append(tid)

        # Issue new token on the target network
        new_token = self._issue_token_locked(session_id, device_id, new_network, security_level)

        self._log(
            "ROTATE", session_id, new_token.token_id, new_network, "OK",
            f"Revoked {len(revoked)} prior token(s); new TTL={TTL_BY_SECURITY[security_level]}s"
        )
        return new_token, new_key

    def revoke_session(self, session_id: str) -> int:
        """
        Revoke all active tokens for a session (e.g., on ABORT/anomaly).
        Returns the number of tokens revoked.
        """
        with self._lock:
            if session_id not in self._sessions:
                # CL-022: graceful no-op for an unknown session, recorded accurately in the audit trail
                self._log("REVOKE", session_id, "ALL", "ALL", "FAIL",
                          "Unknown session — nothing to revoke")
                return 0
            count = 0
            for tok in list(self._tokens.values()):
                if tok.session_id == session_id and tok.state not in (
                    TokenState.REVOKED, TokenState.EXPIRED
                ):
                    tok.state = TokenState.REVOKED
                    count += 1

            self._sessions[session_id] = SessionState.REVOKED

            self._log("REVOKE", session_id, "ALL", "ALL", "OK",
                      f"Session revoked — {count} token(s) invalidated")
            return count

    # ── Audit log ─────────────────────────────────────────────────────────

    def _log(
        self,
        event_type: str,
        session_id: str,
        token_id:   str,
        network:    str,
        outcome:    str,
        detail:     str,
    ) -> None:
        """Append a chained, tamper-evident audit entry (atomic under the layer lock)."""
        with self._lock:
            self._log_locked(event_type, session_id, token_id, network, outcome, detail)

    def _log_locked(self, event_type, session_id, token_id, network, outcome, detail) -> None:
        entry = AuditEntry(
            timestamp=time.time(),
            event_type=event_type,
            session_id=session_id,
            token_id=token_id,
            network=network,
            outcome=outcome,
            detail=detail,
            prev_hash=self._last_hash,
        )
        entry.entry_hash = entry.compute_hash()
        self._last_hash = entry.entry_hash
        self._audit_log.append(entry)

    @property
    def audit_log(self) -> list[AuditEntry]:
        with self._lock:
            return list(self._audit_log)

    def verify_audit_chain(self) -> tuple[bool, str]:
        """
        Verify the integrity of the tamper-evident audit chain.
        Returns (intact: bool, message: str).
        """
        with self._lock:
            return self._verify_audit_chain_locked()

    def _verify_audit_chain_locked(self) -> tuple[bool, str]:
        if not self._audit_log:
            return True, "Audit log is empty"

        prev = "GENESIS"
        for i, entry in enumerate(self._audit_log):
            if entry.prev_hash != prev:
                return False, f"Chain broken at entry {i} — prev_hash mismatch"
            expected = entry.compute_hash()
            if entry.entry_hash != expected:
                return False, f"Entry {i} hash tampered"
            prev = entry.entry_hash

        return True, f"Audit chain intact — {len(self._audit_log)} entries verified"

    def print_audit_log(self) -> None:
        """Print the full audit log to stdout."""
        print(f"\n{'='*65}")
        print("CASHP Component 3 — Audit Log")
        print(f"{'='*65}")
        for i, e in enumerate(self._audit_log):
            print(f"[{i:03d}] {e.event_type:<10} {e.session_id} | "
                  f"{e.network:<5} | {e.outcome:<6} | {e.detail}")
        intact, msg = self.verify_audit_chain()
        print(f"\nChain integrity: {'✓ ' + msg if intact else '✗ ' + msg}")
        print(f"{'='*65}")
