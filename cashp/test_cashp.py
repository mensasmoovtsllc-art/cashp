"""
CASHP — Context-Aware Secure Handover Protocol
Full Unit Test Suite

Colorado Technical University
DCS Cybersecurity & Information Assurance
Sabastian EL-Mensah | Student ID: 30721436

Test coverage
-------------
Component 1 — CASHPDecisionEngine : 43 tests
Component 2 — CASHPAnomalyDetector :  8 tests
Component 3 — CASHPCryptoLayer     : 14 tests
Total                               : 65 tests
"""

import time
import unittest
import numpy as np

from decision_engine import (
    CASHPDecisionEngine, NetworkState, HandoverDecision,
    ThresholdConfig, SignalContext, SessionContext,
    EnvironmentContext, SecurityLevel as DESecurityLevel,
)
from anomaly_detector import (
    CASHPAnomalyDetector, generate_synthetic_dataset, FEATURE_NAMES,
)
from crypto_layer import (
    CASHPCryptoLayer, SecurityLevel, TokenState, SessionState, TTL_BY_SECURITY,
)


# ─── Helpers ──────────────────────────────────────────────────────────────────

def stable_signal(**overrides) -> SignalContext:
    defaults = dict(rssi_dbm=-55.0, snr_db=25.0, packet_loss_pct=0.5,
                    wifi_available=False, ftm_active=False)
    defaults.update(overrides)
    return SignalContext(**defaults)

def degraded_signal(**overrides) -> SignalContext:
    defaults = dict(rssi_dbm=-70.0, snr_db=15.0, packet_loss_pct=1.0,
                    wifi_available=False)
    defaults.update(overrides)
    return SignalContext(**defaults)

def critical_signal(**overrides) -> SignalContext:
    defaults = dict(rssi_dbm=-80.0, snr_db=5.0, packet_loss_pct=8.0,
                    wifi_available=True)
    defaults.update(overrides)
    return SignalContext(**defaults)

def session(anomaly_score=0.0) -> SessionContext:
    return SessionContext(
        session_id="sess_test",
        device_id="dev_01",
        security_level=DESecurityLevel.MEDIUM,
        anomaly_score=anomaly_score,
    )


# ─────────────────────────────────────────────────────────────────────────────
# COMPONENT 1 TESTS — Decision Engine (43 tests)
# ─────────────────────────────────────────────────────────────────────────────

class TestThresholdDefaults(unittest.TestCase):
    """TC-DE-001 to TC-DE-005: Default threshold values."""

    def setUp(self):
        self.t = ThresholdConfig()

    def test_rssi_stable_default(self):
        """TC-DE-001: Default RSSI_STABLE boundary is -65.0 dBm."""
        self.assertEqual(self.t.rssi_stable_dbm, -65.0)

    def test_snr_stable_default(self):
        """TC-DE-002: Default SNR_STABLE boundary is 20.0 dB."""
        self.assertEqual(self.t.snr_stable_db, 20.0)

    def test_rssi_degrading_default(self):
        """TC-DE-003: Default RSSI_DEGRADING boundary is -75.0 dBm."""
        self.assertEqual(self.t.rssi_degrading_dbm, -75.0)

    def test_snr_degrading_default(self):
        """TC-DE-004: Default SNR_DEGRADING boundary is 10.0 dB."""
        self.assertEqual(self.t.snr_degrading_db, 10.0)

    def test_packet_loss_default(self):
        """TC-DE-005: Default packet loss threshold is 5.0%."""
        self.assertEqual(self.t.packet_loss_threshold_pct, 5.0)


class TestInitialState(unittest.TestCase):
    """TC-DE-006 to TC-DE-008: Engine initialisation."""

    def test_initial_state_is_lifi_stable(self):
        """TC-DE-006: Engine initialises to LIFI_STABLE."""
        eng = CASHPDecisionEngine()
        self.assertEqual(eng.state, NetworkState.LIFI_STABLE)

    def test_history_empty_on_init(self):
        """TC-DE-007: History is empty before first evaluation."""
        eng = CASHPDecisionEngine()
        self.assertEqual(len(eng.history), 0)

    def test_custom_thresholds_accepted(self):
        """TC-DE-008: Custom ThresholdConfig is stored correctly."""
        t = ThresholdConfig(rssi_stable_dbm=-60.0)
        eng = CASHPDecisionEngine(thresholds=t)
        self.assertEqual(eng.thresholds.rssi_stable_dbm, -60.0)


class TestStableState(unittest.TestCase):
    """TC-DE-009 to TC-DE-015: LIFI_STABLE behaviour."""

    def setUp(self):
        self.eng = CASHPDecisionEngine()

    def test_stable_signal_maintains_lifi(self):
        """TC-DE-009: Strong signal produces MAINTAIN_LIFI."""
        r = self.eng.evaluate(stable_signal(), session())
        self.assertEqual(r.decision, HandoverDecision.MAINTAIN_LIFI)

    def test_stable_state_unchanged(self):
        """TC-DE-010: State remains LIFI_STABLE on strong signal."""
        self.eng.evaluate(stable_signal(), session())
        self.assertEqual(self.eng.state, NetworkState.LIFI_STABLE)

    def test_rssi_at_exact_boundary_is_stable(self):
        """TC-DE-011: RSSI exactly -65.0 dBm (boundary) is STABLE (>= logic)."""
        r = self.eng.evaluate(stable_signal(rssi_dbm=-65.0, snr_db=25.0), session())
        self.assertEqual(r.current_state, NetworkState.LIFI_STABLE)

    def test_snr_at_exact_boundary_is_stable(self):
        """TC-DE-012: SNR exactly 20.0 dB (boundary) is STABLE (>= logic)."""
        r = self.eng.evaluate(stable_signal(rssi_dbm=-60.0, snr_db=20.0), session())
        self.assertEqual(r.current_state, NetworkState.LIFI_STABLE)

    def test_rssi_just_below_stable_triggers_degrading(self):
        """TC-DE-013: RSSI at -65.1 dBm drops to LIFI_DEGRADING."""
        r = self.eng.evaluate(stable_signal(rssi_dbm=-65.1, snr_db=25.0), session())
        self.assertEqual(r.current_state, NetworkState.LIFI_DEGRADING)

    def test_snr_just_below_stable_triggers_degrading(self):
        """TC-DE-014: SNR at 19.9 dB drops to LIFI_DEGRADING."""
        r = self.eng.evaluate(stable_signal(rssi_dbm=-60.0, snr_db=19.9), session())
        self.assertEqual(r.current_state, NetworkState.LIFI_DEGRADING)

    def test_critical_from_stable_skips_to_handover(self):
        """TC-DE-015: Critical signal from STABLE skips DEGRADING → HANDOVER_ACTIVE."""
        r = self.eng.evaluate(critical_signal(), session())
        self.assertEqual(r.current_state, NetworkState.HANDOVER_ACTIVE)


class TestDegradingState(unittest.TestCase):
    """TC-DE-016 to TC-DE-023: LIFI_DEGRADING behaviour."""

    def setUp(self):
        self.eng = CASHPDecisionEngine()
        # Enter DEGRADING
        self.eng.evaluate(stable_signal(rssi_dbm=-70.0, snr_db=15.0), session())
        self.assertEqual(self.eng.state, NetworkState.LIFI_DEGRADING)

    def test_degrading_decision_is_prepare(self):
        """TC-DE-016: LIFI_DEGRADING produces PREPARE_HANDOVER decision."""
        r = self.eng.evaluate(degraded_signal(), session())
        self.assertEqual(r.decision, HandoverDecision.PREPARE_HANDOVER)

    def test_token_pregeneration_flagged_in_degrading(self):
        """TC-DE-017: initiate_token_pregeneration=True while in DEGRADING."""
        r = self.eng.evaluate(degraded_signal(), session())
        self.assertTrue(r.initiate_token_pregeneration)

    def test_recovery_returns_to_stable(self):
        """TC-DE-018: Recovery to strong signal restores LIFI_STABLE."""
        r = self.eng.evaluate(stable_signal(), session())
        self.assertEqual(r.current_state, NetworkState.LIFI_STABLE)

    def test_critical_from_degrading_triggers_handover(self):
        """TC-DE-019: Critical signal from DEGRADING → HANDOVER_ACTIVE."""
        r = self.eng.evaluate(critical_signal(), session())
        self.assertEqual(r.current_state, NetworkState.HANDOVER_ACTIVE)

    def test_rssi_at_handover_boundary(self):
        """TC-DE-020: RSSI exactly at -75.0 stays in DEGRADING (boundary)."""
        r = self.eng.evaluate(degraded_signal(rssi_dbm=-75.0, packet_loss_pct=0.1), session())
        self.assertEqual(r.current_state, NetworkState.LIFI_DEGRADING)

    def test_rssi_below_handover_boundary(self):
        """TC-DE-021: RSSI at -75.1 triggers HANDOVER_ACTIVE."""
        r = self.eng.evaluate(degraded_signal(rssi_dbm=-75.1, packet_loss_pct=0.1), session())
        self.assertEqual(r.current_state, NetworkState.HANDOVER_ACTIVE)

    def test_packet_loss_at_threshold(self):
        """TC-DE-022: Packet loss exactly 5.0% stays in DEGRADING (> logic)."""
        r = self.eng.evaluate(degraded_signal(rssi_dbm=-70.0, packet_loss_pct=5.0), session())
        self.assertEqual(r.current_state, NetworkState.LIFI_DEGRADING)

    def test_packet_loss_above_threshold(self):
        """TC-DE-023: Packet loss at 5.1% triggers HANDOVER_ACTIVE."""
        r = self.eng.evaluate(degraded_signal(rssi_dbm=-70.0, packet_loss_pct=5.1), session())
        self.assertEqual(r.current_state, NetworkState.HANDOVER_ACTIVE)


class TestHandoverActiveState(unittest.TestCase):
    """TC-DE-024 to TC-DE-029: HANDOVER_ACTIVE behaviour."""

    def setUp(self):
        self.eng = CASHPDecisionEngine()
        self.eng.evaluate(critical_signal(wifi_available=False), session())
        self.assertEqual(self.eng.state, NetworkState.HANDOVER_ACTIVE)

    def test_awaits_wifi_without_association(self):
        """TC-DE-024: Without Wi-Fi confirmation stays in HANDOVER_ACTIVE."""
        r = self.eng.evaluate(critical_signal(wifi_available=False), session())
        self.assertEqual(r.current_state, NetworkState.HANDOVER_ACTIVE)

    def test_wifi_confirmation_triggers_fallback(self):
        """TC-DE-025: Wi-Fi association confirmed → WIFI_FALLBACK."""
        r = self.eng.evaluate(critical_signal(wifi_available=True), session())
        self.assertEqual(r.current_state, NetworkState.WIFI_FALLBACK)

    def test_key_rotation_on_wifi_fallback(self):
        """TC-DE-026: initiate_key_rotation=True on WIFI_FALLBACK transition."""
        r = self.eng.evaluate(critical_signal(wifi_available=True), session())
        self.assertTrue(r.initiate_key_rotation)

    def test_decision_is_execute_in_handover(self):
        """TC-DE-027: Decision is EXECUTE_HANDOVER while in HANDOVER_ACTIVE."""
        r = self.eng.evaluate(critical_signal(wifi_available=False), session())
        self.assertEqual(r.decision, HandoverDecision.EXECUTE_HANDOVER)

    def test_execute_decision_on_fallback_transition(self):
        """TC-DE-028: Decision is EXECUTE_HANDOVER when transitioning to WIFI_FALLBACK."""
        r = self.eng.evaluate(critical_signal(wifi_available=True), session())
        self.assertEqual(r.decision, HandoverDecision.EXECUTE_HANDOVER)

    def test_previous_state_recorded(self):
        """TC-DE-029: previous_state recorded correctly in HandoverResult."""
        r = self.eng.evaluate(critical_signal(wifi_available=True), session())
        self.assertEqual(r.previous_state, NetworkState.HANDOVER_ACTIVE)


class TestWifiFallbackState(unittest.TestCase):
    """TC-DE-030 to TC-DE-037: WIFI_FALLBACK behaviour."""

    def setUp(self):
        self.eng = CASHPDecisionEngine()
        # Walk to WIFI_FALLBACK
        self.eng.evaluate(critical_signal(wifi_available=False), session())
        self.eng.evaluate(critical_signal(wifi_available=True), session())
        self.assertEqual(self.eng.state, NetworkState.WIFI_FALLBACK)

    def test_maintains_wifi_on_poor_lifi(self):
        """TC-DE-030: Stays in WIFI_FALLBACK when Li-Fi signal poor."""
        r = self.eng.evaluate(critical_signal(), session())
        self.assertEqual(r.current_state, NetworkState.WIFI_FALLBACK)

    def test_maintains_wifi_decision(self):
        """TC-DE-031: Decision is MAINTAIN_WIFI in WIFI_FALLBACK."""
        r = self.eng.evaluate(critical_signal(), session())
        self.assertEqual(r.decision, HandoverDecision.MAINTAIN_WIFI)

    def test_hysteresis_blocks_premature_return(self):
        """TC-DE-032: Hysteresis guard prevents immediate return to Li-Fi."""
        r = self.eng.evaluate(stable_signal(rssi_dbm=-55.0, snr_db=25.0), session())
        self.assertNotEqual(r.current_state, NetworkState.LIFI_STABLE)

    def test_return_after_hysteresis(self):
        """TC-DE-033: Return to Li-Fi allowed after hysteresis window."""
        eng = CASHPDecisionEngine(thresholds=ThresholdConfig(return_hysteresis_s=0.0))
        eng.evaluate(critical_signal(wifi_available=False), session())
        eng.evaluate(critical_signal(wifi_available=True), session())
        # Now signal recovers — hysteresis is 0
        r = eng.evaluate(stable_signal(rssi_dbm=-55.0, snr_db=25.0), session())
        self.assertEqual(r.current_state, NetworkState.LIFI_STABLE)

    def test_return_to_lifi_decision(self):
        """TC-DE-034: Decision is RETURN_TO_LIFI on successful return."""
        eng = CASHPDecisionEngine(thresholds=ThresholdConfig(return_hysteresis_s=0.0))
        eng.evaluate(critical_signal(wifi_available=False), session())
        eng.evaluate(critical_signal(wifi_available=True), session())
        r = eng.evaluate(stable_signal(rssi_dbm=-55.0, snr_db=25.0), session())
        self.assertEqual(r.decision, HandoverDecision.RETURN_TO_LIFI)

    def test_key_rotation_on_return_to_lifi(self):
        """TC-DE-035: initiate_key_rotation=True on RETURN_TO_LIFI."""
        eng = CASHPDecisionEngine(thresholds=ThresholdConfig(return_hysteresis_s=0.0))
        eng.evaluate(critical_signal(wifi_available=False), session())
        eng.evaluate(critical_signal(wifi_available=True), session())
        r = eng.evaluate(stable_signal(rssi_dbm=-55.0, snr_db=25.0), session())
        self.assertTrue(r.initiate_key_rotation)

    def test_below_return_threshold_stays_wifi(self):
        """TC-DE-036: Signal below return threshold stays in WIFI_FALLBACK."""
        eng = CASHPDecisionEngine(thresholds=ThresholdConfig(
            return_hysteresis_s=0.0, rssi_return_dbm=-60.0
        ))
        eng.evaluate(critical_signal(wifi_available=False), session())
        eng.evaluate(critical_signal(wifi_available=True), session())
        r = eng.evaluate(stable_signal(rssi_dbm=-61.0, snr_db=25.0), session())
        self.assertEqual(r.current_state, NetworkState.WIFI_FALLBACK)

    def test_wifi_entry_timestamp_cleared_after_return(self):
        """TC-DE-037: _wifi_entry_ts cleared after returning to Li-Fi."""
        eng = CASHPDecisionEngine(thresholds=ThresholdConfig(return_hysteresis_s=0.0))
        eng.evaluate(critical_signal(wifi_available=False), session())
        eng.evaluate(critical_signal(wifi_available=True), session())
        eng.evaluate(stable_signal(rssi_dbm=-55.0, snr_db=25.0), session())
        self.assertIsNone(eng._wifi_entry_ts)


class TestAnomalyGate(unittest.TestCase):
    """TC-DE-038 to TC-DE-040: Anomaly score handover blocking."""

    def setUp(self):
        self.eng = CASHPDecisionEngine()

    def test_high_anomaly_blocks_handover(self):
        """TC-DE-038: anomaly_score >= 0.7 blocks handover decision."""
        r = self.eng.evaluate(critical_signal(), session(anomaly_score=0.75))
        self.assertTrue(r.block_handover_anomaly)

    def test_high_anomaly_state_unchanged(self):
        """TC-DE-039: State remains LIFI_STABLE when anomaly blocks handover."""
        self.eng.evaluate(critical_signal(), session(anomaly_score=0.75))
        self.assertEqual(self.eng.state, NetworkState.LIFI_STABLE)

    def test_boundary_anomaly_blocks(self):
        """TC-DE-040: anomaly_score exactly 0.7 triggers the block."""
        r = self.eng.evaluate(degraded_signal(), session(anomaly_score=0.7))
        self.assertTrue(r.block_handover_anomaly)


class TestHistoryAndReset(unittest.TestCase):
    """TC-DE-041 to TC-DE-043: History tracking and state reset."""

    def test_history_grows_with_evaluations(self):
        """TC-DE-041: History list grows by one per evaluate() call."""
        eng = CASHPDecisionEngine()
        for _ in range(5):
            eng.evaluate(stable_signal(), session())
        self.assertEqual(len(eng.history), 5)

    def test_reset_clears_state(self):
        """TC-DE-042: reset() returns engine to LIFI_STABLE."""
        eng = CASHPDecisionEngine()
        eng.evaluate(critical_signal(wifi_available=False), session())
        eng.reset()
        self.assertEqual(eng.state, NetworkState.LIFI_STABLE)

    def test_handover_result_str_not_empty(self):
        """TC-DE-043: HandoverResult __str__ produces non-empty output."""
        eng = CASHPDecisionEngine()
        r = eng.evaluate(stable_signal(), session())
        self.assertTrue(len(str(r)) > 0)


# ─────────────────────────────────────────────────────────────────────────────
# COMPONENT 2 TESTS — Anomaly Detection (8 tests)
# ─────────────────────────────────────────────────────────────────────────────

class TestAnomalyDetectorBasic(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.X, cls.y = generate_synthetic_dataset(n_samples=3000)
        cls.detector = CASHPAnomalyDetector()
        cls.report = cls.detector.train(cls.X, cls.y)

    def test_dataset_shape(self):
        """AD-001: Dataset has correct shape (3000, 5)."""
        self.assertEqual(self.X.shape, (3000, 5))

    def test_f1_meets_target(self):
        """AD-002: Weighted F1-Score >= 0.99 on training data."""
        self.assertGreaterEqual(self.report.f1_weighted, 0.99)

    def test_auc_meets_target(self):
        """AD-003: AUC >= 0.999 on training data."""
        self.assertGreaterEqual(self.report.auc_ovr, 0.999)

    def test_cv_f1_mean_meets_target(self):
        """AD-004: 5-Fold CV F1 mean >= 0.95."""
        self.assertGreaterEqual(self.report.cv_f1_mean, 0.95)

    def test_predict_normal_returns_low_score(self):
        """AD-005: Normal event vector produces anomaly_score < 0.3."""
        x_normal = np.array([12.0, 1.5, 0.05, 25.0, 45.0])
        _, score, _ = self.detector.predict(x_normal)
        self.assertLess(score, 0.3)

    def test_predict_replay_returns_high_score(self):
        """AD-006: Replay attack vector produces anomaly_score > 0.7."""
        x_replay = np.array([3.0, 0.2, 0.85, 12.0, 95.0])
        _, score, _ = self.detector.predict(x_replay)
        self.assertGreater(score, 0.7)

    def test_feature_importances_sum_to_one(self):
        """AD-007: Feature importances sum to approximately 1.0."""
        fi = self.detector.feature_importances
        self.assertAlmostEqual(sum(fi.values()), 1.0, places=5)

    def test_untrained_predict_raises(self):
        """AD-008: Calling predict() before train() raises RuntimeError."""
        d = CASHPAnomalyDetector()
        with self.assertRaises(RuntimeError):
            d.predict(np.zeros(5))


# ─────────────────────────────────────────────────────────────────────────────
# COMPONENT 3 TESTS — Crypto Layer (14 tests)
# ─────────────────────────────────────────────────────────────────────────────

class TestCryptoLayerBasic(unittest.TestCase):

    def setUp(self):
        self.crypto = CASHPCryptoLayer()
        self.sess_id = "sess_001"
        self.dev_id  = "device_A"
        self.crypto.register_session(self.sess_id, self.dev_id, SecurityLevel.MEDIUM)

    def test_register_returns_32_byte_key(self):
        """CL-001: register_session returns a 32-byte derived key."""
        key = self.crypto.register_session("s2", "d2")
        self.assertEqual(len(key), 32)

    def test_issue_token_returns_token(self):
        """CL-002: issue_token returns a SessionToken."""
        from crypto_layer import SessionToken
        tok = self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.MEDIUM)
        self.assertIsInstance(tok, SessionToken)

    def test_ttl_medium_is_300(self):
        """CL-003: MEDIUM security TTL is 300 seconds."""
        tok = self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.MEDIUM)
        self.assertAlmostEqual(tok.expires_at - tok.issued_at, 300, delta=1)

    def test_ttl_high_is_120(self):
        """CL-004: HIGH security TTL is 120 seconds."""
        tok = self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.HIGH)
        self.assertAlmostEqual(tok.expires_at - tok.issued_at, 120, delta=1)

    def test_ttl_low_is_600(self):
        """CL-005: LOW security TTL is 600 seconds."""
        tok = self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.LOW)
        self.assertAlmostEqual(tok.expires_at - tok.issued_at, 600, delta=1)

    def test_valid_token_validates(self):
        """CL-006: A freshly issued token validates successfully."""
        tok = self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.MEDIUM)
        valid, _ = self.crypto.validate_token(tok, "lifi", self.sess_id)
        self.assertTrue(valid)

    def test_wrong_network_fails_validation(self):
        """CL-007: Token issued for lifi fails validation on wifi."""
        tok = self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.MEDIUM)
        valid, reason = self.crypto.validate_token(tok, "wifi", self.sess_id)
        self.assertFalse(valid)
        self.assertIn("mismatch", reason.lower())

    def test_key_rotation_issues_new_token(self):
        """CL-008: rotate_key returns a new SessionToken for target network."""
        old_tok = self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.MEDIUM)
        new_tok, _ = self.crypto.rotate_key(self.sess_id, self.dev_id, old_tok, "wifi")
        self.assertEqual(new_tok.network_type, "wifi")

    def test_old_token_revoked_after_rotation(self):
        """CL-009: Old token is REVOKED after key rotation."""
        old_tok = self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.MEDIUM)
        self.crypto.rotate_key(self.sess_id, self.dev_id, old_tok, "wifi")
        self.assertEqual(old_tok.state, TokenState.REVOKED)

    def test_revoke_session_invalidates_tokens(self):
        """CL-010: revoke_session marks all active tokens REVOKED."""
        tok = self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.MEDIUM)
        count = self.crypto.revoke_session(self.sess_id)
        self.assertGreater(count, 0)
        self.assertEqual(tok.state, TokenState.REVOKED)

    def test_revoked_token_fails_validation(self):
        """CL-011: A revoked token fails validation."""
        tok = self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.MEDIUM)
        self.crypto.revoke_session(self.sess_id)
        valid, reason = self.crypto.validate_token(tok, "lifi", self.sess_id)
        self.assertFalse(valid)

    def test_audit_log_populated(self):
        """CL-012: Audit log grows with token operations."""
        initial = len(self.crypto.audit_log)
        self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.MEDIUM)
        self.assertGreater(len(self.crypto.audit_log), initial)

    def test_audit_chain_integrity(self):
        """CL-013: Tamper-evident audit chain verifies as intact."""
        self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.MEDIUM)
        intact, msg = self.crypto.verify_audit_chain()
        self.assertTrue(intact, msg)

    def test_hmac_tampering_detected(self):
        """CL-014: Tampered HMAC signature fails validation."""
        tok = self.crypto.issue_token(self.sess_id, self.dev_id, "lifi", SecurityLevel.MEDIUM)
        tok.hmac_signature = "aabbccdd" * 8  # corrupt the signature
        valid, reason = self.crypto.validate_token(tok, "lifi", self.sess_id)
        self.assertFalse(valid)
        self.assertIn("tampered", reason.lower())


# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite  = loader.loadTestsFromModule(__import__("__main__"))
    runner = unittest.TextTestRunner(verbosity=2)
    runner.run(suite)
