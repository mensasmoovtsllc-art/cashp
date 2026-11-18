"""
CASHP Sprint 3 — Crypto edge-case hardening tests (CL-015 to CL-022)
Specified in Table 8 of the CASHP v0.1.0 Prototype Build & Testing Guide (July 2026),
plus two additional integrity probes found during Sprint 3 (S3-X1, S3-X2).
Development environment only (local Python) — not the IBM SkillsBuild formal evaluation.

Run from the cashp/ directory:   python3 test_sprint3.py
"""
import dataclasses
import sys
import threading
import time
import unittest
from unittest import mock

import crypto_layer
from crypto_layer import CASHPCryptoLayer, SecurityLevel, TokenState, GRACE_PERIOD_S

HIGH, MED, LOW = SecurityLevel.HIGH, SecurityLevel.MEDIUM, SecurityLevel.LOW


class FrozenClock:
    """Deterministic replacement for time.time() inside crypto_layer."""
    def __init__(self, t=1_000_000.0): self.t = t
    def __call__(self): return self.t


class Sprint3Base(unittest.TestCase):
    def setUp(self):
        self.clock = FrozenClock()
        p = mock.patch.object(crypto_layer.time, "time", self.clock)
        p.start(); self.addCleanup(p.stop)
        self.c = CASHPCryptoLayer()
        self.c.register_session("S1", "DEV1", HIGH)


class TestCL015GracePeriodBoundary(Sprint3Base):
    """CL-015 (HIGH): exactly expires_at + 3.0 s is still GRACE; + 3.001 s fails."""
    def test_cl015a_at_expiry_valid(self):
        t = self.c.issue_token("S1", "DEV1", "lifi", MED)
        self.clock.t = t.expires_at
        ok, reason = self.c.validate_token(t, "lifi", "S1")
        self.assertTrue(ok); self.assertNotIn("GRACE", reason)

    def test_cl015b_exact_grace_boundary_is_grace(self):
        t = self.c.issue_token("S1", "DEV1", "lifi", MED)
        self.clock.t = t.expires_at + GRACE_PERIOD_S
        ok, reason = self.c.validate_token(t, "lifi", "S1")
        self.assertTrue(ok); self.assertIn("GRACE", reason)

    def test_cl015c_just_past_grace_fails(self):
        t = self.c.issue_token("S1", "DEV1", "lifi", MED)
        self.clock.t = t.expires_at + GRACE_PERIOD_S + 0.001
        ok, reason = self.c.validate_token(t, "lifi", "S1")
        self.assertFalse(ok); self.assertIn("expired", reason.lower())
        self.assertEqual(t.state, TokenState.EXPIRED)

    def test_cl015d_all_tiers(self):
        for lvl, ttl in ((HIGH, 120), (MED, 300), (LOW, 600)):
            self.clock.t = 1_000_000.0
            t = self.c.issue_token("S1", "DEV1", "wifi", lvl)
            self.clock.t = t.issued_at + ttl + 3.0
            self.assertTrue(self.c.validate_token(t, "wifi", "S1")[0], lvl)
            self.clock.t = t.issued_at + ttl + 3.001
            self.assertFalse(self.c.validate_token(t, "wifi", "S1")[0], lvl)


class TestCL016ConcurrentIssuance(unittest.TestCase):
    """CL-016 (HIGH): tokens issued simultaneously for one session are all tracked; the audit
    chain survives concurrency. Thread switching is forced so races are exposed, not hidden."""
    def setUp(self):
        self.c = CASHPCryptoLayer()
        self.c.register_session("S1", "DEV1", HIGH)
        old = sys.getswitchinterval(); sys.setswitchinterval(1e-6)
        self.addCleanup(sys.setswitchinterval, old)
        real = time.time
        def yielding_time():
            time.sleep(0); return real()
        p = mock.patch.object(crypto_layer.time, "time", yielding_time)
        p.start(); self.addCleanup(p.stop)

    def test_cl016a_two_simultaneous_tokens(self):
        b, out = threading.Barrier(2), []
        def w(net):
            b.wait(); out.append(self.c.issue_token("S1", "DEV1", net, HIGH))
        ts = [threading.Thread(target=w, args=(n,)) for n in ("lifi", "wifi")]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len({t.token_id for t in out}), 2)
        for t in out:
            self.assertTrue(self.c.validate_token(t, t.network_type, "S1")[0])

    def test_cl016b_stress_1000_tokens_chain_intact(self):
        b, out, lk = threading.Barrier(50), [], threading.Lock()
        def w():
            b.wait()
            for _ in range(20):
                tok = self.c.issue_token("S1", "DEV1", "lifi", HIGH)
                with lk: out.append(tok)
        ts = [threading.Thread(target=w) for _ in range(50)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len({t.token_id for t in out}), 1000)
        self.assertEqual(sum(1 for t in self.c._tokens.values() if t.session_id == "S1"), 1000)
        intact, msg = self.c.verify_audit_chain()
        self.assertTrue(intact, msg)

    def test_cl016c_issue_while_rotating(self):
        errors, stop = [], threading.Event()
        tok = [self.c.issue_token("S1", "DEV1", "lifi", HIGH)]
        def issuer():
            try:
                while not stop.is_set(): self.c.issue_token("S1", "DEV1", "wifi", HIGH)
            except Exception as e: errors.append(repr(e))
        def rotator():
            try:
                for _ in range(200): tok[0], _k = self.c.rotate_key("S1", "DEV1", tok[0], "lifi", HIGH)
            except Exception as e: errors.append(repr(e))
            finally: stop.set()
        ts = [threading.Thread(target=issuer) for _ in range(4)] + [threading.Thread(target=rotator)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(errors, [])
        self.assertTrue(self.c.verify_audit_chain()[0])


class TestCL017TokenExpiryUnderLoad(Sprint3Base):
    """CL-017 (HIGH): TTL = 1 s, validated at 1.1 s, must not be VALID.
    Reconciled with CL-015: at TTL + 0.1 s the token is inside the 3 s grace window (GRACE);
    it is EXPIRED once TTL + grace has elapsed. See report finding F-1."""
    def setUp(self):
        super().setUp()
        p = mock.patch.dict(crypto_layer.TTL_BY_SECURITY, {HIGH: 1}); p.start(); self.addCleanup(p.stop)

    def test_cl017a_1000_tokens(self):
        toks = [self.c.issue_token("S1", "DEV1", "lifi", HIGH) for _ in range(1000)]
        self.clock.t += 1.1
        res = [self.c.validate_token(t, "lifi", "S1") for t in toks]
        self.assertFalse(any(ok and "GRACE" not in r for ok, r in res), "a token was fully VALID")
        self.assertTrue(all("GRACE" in r for _, r in res))
        self.clock.t += GRACE_PERIOD_S
        self.assertTrue(all(not ok for ok, _ in (self.c.validate_token(t, "lifi", "S1") for t in toks)))

    def test_cl017b_real_clock_single_token(self):
        mock.patch.stopall()                       # use the real wall clock
        p = mock.patch.dict(crypto_layer.TTL_BY_SECURITY, {HIGH: 1}); p.start(); self.addCleanup(p.stop)
        c = CASHPCryptoLayer(); c.register_session("R1", "DEV1", HIGH)
        t = c.issue_token("R1", "DEV1", "lifi", HIGH)
        time.sleep(1.1)
        ok, reason = c.validate_token(t, "lifi", "R1")
        self.assertIn("GRACE", reason)


class TestCL018RotationUnderActiveGrace(Sprint3Base):
    """CL-018 (HIGH): rotating while the old token is in grace revokes it immediately, and
    validation must report it as REVOKED (not as tampered)."""
    def test_cl018a_grace_token_revoked(self):
        old = self.c.issue_token("S1", "DEV1", "lifi", HIGH)
        self.clock.t = old.expires_at + 1.5
        self.assertIn("GRACE", self.c.validate_token(old, "lifi", "S1")[1])
        new, _ = self.c.rotate_key("S1", "DEV1", old, "wifi", HIGH)
        ok, reason = self.c.validate_token(old, "lifi", "S1")
        self.assertFalse(ok)
        self.assertEqual(old.state, TokenState.REVOKED)
        self.assertIn("revoked", reason.lower(), f"revoked token misreported as: {reason}")
        self.assertTrue(self.c.validate_token(new, "wifi", "S1")[0])

    def test_cl018b_bridge_tokens_reported_revoked(self):
        old = self.c.issue_token("S1", "DEV1", "lifi", HIGH)
        bridges = [self.c.issue_token("S1", "DEV1", "wifi", HIGH) for _ in range(3)]
        self.c.rotate_key("S1", "DEV1", old, "wifi", HIGH)
        for b in bridges:
            ok, reason = self.c.validate_token(b, "wifi", "S1")
            self.assertFalse(ok); self.assertIn("revoked", reason.lower(), reason)


class TestCL019AuditChainTamperDetection(Sprint3Base):
    """CL-019 (MEDIUM): mid-chain corruption makes verify_audit_chain() return False."""
    def _populate(self):
        t = self.c.issue_token("S1", "DEV1", "lifi", HIGH)
        self.c.validate_token(t, "lifi", "S1")
        t2, _ = self.c.rotate_key("S1", "DEV1", t, "wifi", HIGH)
        self.c.validate_token(t2, "wifi", "S1")
        self.c.revoke_session("S1")
        self.assertTrue(self.c.verify_audit_chain()[0])
        return len(self.c._audit_log) // 2

    def test_cl019a_corrupt_entry_hash(self):
        i = self._populate(); self.c._audit_log[i].entry_hash = "f" * 64
        self.assertFalse(self.c.verify_audit_chain()[0])

    def test_cl019b_edit_without_rehash(self):
        i = self._populate(); self.c._audit_log[i].detail = "nothing happened"
        self.assertFalse(self.c.verify_audit_chain()[0])

    def test_cl019c_edit_and_rehash(self):
        i = self._populate(); e = self.c._audit_log[i]
        e.outcome = "FAIL" if e.outcome == "OK" else "OK"; e.entry_hash = e.compute_hash()
        self.assertFalse(self.c.verify_audit_chain()[0])

    def test_cl019d_deleted_entry(self):
        i = self._populate(); del self.c._audit_log[i]
        self.assertFalse(self.c.verify_audit_chain()[0])


class TestCL020MultiSessionIsolation(Sprint3Base):
    """CL-020 (HIGH): tokens do not cross-validate between sessions."""
    def setUp(self):
        super().setUp()
        self.c.register_session("S2", "DEV2", HIGH)
        self.a = self.c.issue_token("S1", "DEV1", "lifi", HIGH)
        self.b = self.c.issue_token("S2", "DEV2", "lifi", HIGH)

    def test_cl020a_token_rejected_in_other_session(self):
        for tok, other in ((self.a, "S2"), (self.b, "S1")):
            ok, reason = self.c.validate_token(tok, "lifi", other)
            self.assertFalse(ok)
            self.assertIn("session", reason.lower(), f"cross-session token rejected for the wrong reason: {reason}")

    def test_cl020b_rotation_and_revocation_scoped(self):
        self.c.rotate_key("S1", "DEV1", self.a, "wifi", HIGH)
        self.assertTrue(self.c.validate_token(self.b, "lifi", "S2")[0])
        self.c.revoke_session("S1")
        self.assertTrue(self.c.validate_token(self.b, "lifi", "S2")[0])


class TestCL021KeyDerivationUniqueness(Sprint3Base):
    """CL-021 (MEDIUM): same session_id registered twice with different device_ids -> different keys."""
    def test_cl021a_different_devices_different_keys(self):
        k1 = self.c.register_session("SX", "DEV_A", HIGH)
        k2 = self.c.register_session("SX", "DEV_B", HIGH)
        self.assertNotEqual(k1, k2)

    def test_cl021b_distinct_sessions_distinct_keys(self):
        self.assertNotEqual(self.c.register_session("SA", "DEV"), self.c.register_session("SB", "DEV"))


class TestCL022RevokeNonExistentSession(Sprint3Base):
    """CL-022 (LOW): revoke_session() on an unregistered session is handled gracefully."""
    def test_cl022a_returns_zero_no_exception(self):
        self.assertEqual(self.c.revoke_session("NO_SUCH_SESSION"), 0)

    def test_cl022b_chain_intact_and_others_unaffected(self):
        t = self.c.issue_token("S1", "DEV1", "lifi", HIGH)
        self.c.revoke_session("NO_SUCH_SESSION")
        self.assertTrue(self.c.verify_audit_chain()[0])
        self.assertTrue(self.c.validate_token(t, "lifi", "S1")[0])
        self.assertNotIn("NO_SUCH_SESSION", self.c._sessions)


class TestS3AdditionalIntegrityProbes(Sprint3Base):
    """Probes added during Sprint 3 (not in Guide Table 8)."""
    def test_s3x1_presented_token_signature_is_verified(self):
        """S3-X1: a presented token whose fields/signature were forged must be rejected, even if
        it reuses the token_id of a genuine token."""
        t = self.c.issue_token("S1", "DEV1", "lifi", HIGH)
        forged = dataclasses.replace(t, device_id="ATTACKER", hmac_signature="00" * 32)
        self.assertFalse(self.c.validate_token(forged, "lifi", "S1")[0])

    def test_s3x2_revoked_session_cannot_issue(self):
        """S3-X2: after revoke_session(), no new token may be issued until the session is
        re-registered (Scenario 6: sustained-threat revocation must stick)."""
        self.c.revoke_session("S1")
        with self.assertRaises(Exception):
            self.c.issue_token("S1", "DEV1", "lifi", HIGH)


if __name__ == "__main__":
    unittest.main(verbosity=2)
