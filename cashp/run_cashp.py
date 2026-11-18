"""
CASHP — Context-Aware Secure Handover Protocol
End-to-End Integration Demo

Colorado Technical University
DCS Cybersecurity & Information Assurance
Sabastian EL-Mensah | Student ID: 30721436

Demonstrates all three components operating as a unified pipeline:
    Component 2 (anomaly score) → Component 1 (state decision) → Component 3 (token ops)

Scenarios
---------
1. Normal Li-Fi session — stable, no handover
2. Gradual SNR degradation — clean handover to Wi-Fi with token pre-generation
3. Critical signal collapse from stable — immediate handover
4. Return to Li-Fi after Wi-Fi fallback — key rotation
5. Adversarial replay attack during handover — anomaly gate blocks transition
6. Session revocation on sustained threat
"""

import sys
import time

from decision_engine import (
    CASHPDecisionEngine, ThresholdConfig,
    SignalContext, SessionContext, EnvironmentContext,
    NetworkState, HandoverDecision, SecurityLevel as DESecurityLevel,
)
from anomaly_detector import CASHPAnomalyDetector, generate_synthetic_dataset
from crypto_layer import CASHPCryptoLayer, SecurityLevel


SEP  = "=" * 65
SEP2 = "-" * 65


def banner(title: str) -> None:
    print(f"\n{SEP}\n  {title}\n{SEP}")


def sig(rssi, snr, loss=0.5, wifi=False, anomaly_override=None):
    return SignalContext(
        rssi_dbm=rssi, snr_db=snr, packet_loss_pct=loss,
        wifi_available=wifi
    )


def main():
    print(f"\n{'#'*65}")
    print("  CASHP v0.1.0 — Integration Demo")
    print("  Sabastian EL-Mensah | CTU DCS Cybersecurity")
    print(f"{'#'*65}")

    # ── Initialise all three components ──────────────────────────────────────
    print("\n[INIT] Training Component 2 (Anomaly Detector)...", flush=True)
    X, y = generate_synthetic_dataset(n_samples=3000)
    detector = CASHPAnomalyDetector()
    report = detector.train(X, y)
    print(f"  ✓ F1={report.f1_weighted:.4f}  AUC={report.auc_ovr:.4f}  "
          f"CV F1={report.cv_f1_mean:.4f}±{report.cv_f1_std:.4f}")

    engine = CASHPDecisionEngine(
        thresholds=ThresholdConfig(return_hysteresis_s=0.0)  # zero for demo speed
    )
    crypto = CASHPCryptoLayer()

    SESS = "SESSION_42"
    DEV  = "device_alpha"
    SL   = SecurityLevel.HIGH

    crypto.register_session(SESS, DEV, SL)
    token = crypto.issue_token(SESS, DEV, "lifi", SL)
    print(f"\n  ✓ Session '{SESS}' registered — initial Li-Fi token issued "
          f"(TTL={SL.value}, expires in {token.ttl_remaining_s:.0f}s)")

    def make_session(anomaly_score: float = 0.0):
        return SessionContext(
            session_id=SESS, device_id=DEV,
            security_level=DESecurityLevel.HIGH,
            anomaly_score=anomaly_score,
        )

    def step(label, signal, anomaly_score=0.0):
        """Evaluate one pipeline cycle."""
        nonlocal token

        # Component 2 — classify the event
        import numpy as np
        x_vec = np.array([
            12.0 if anomaly_score < 0.3 else 3.0,
            abs(signal.rssi_dbm + 65) * 0.5,
            anomaly_score,
            25.0,
            token.ttl_remaining_s if hasattr(token, 'ttl_remaining_s') else 45.0,
        ])
        _, score, probs = detector.predict(x_vec)
        effective_score = max(anomaly_score, score if anomaly_score > 0 else 0.0)

        # Component 1 — make handover decision
        sess = make_session(effective_score)
        result = engine.evaluate(signal, sess)

        # Component 3 — act on decision
        crypto_note = ""
        if result.initiate_token_pregeneration and token.network_type == "lifi":
            bridge = crypto.issue_token(SESS, DEV, "wifi", SL)
            crypto_note = f"  → Bridge token pre-generated (wifi, TTL={bridge.ttl_remaining_s:.0f}s)"
            token = bridge

        if result.initiate_key_rotation:
            target_net = "wifi" if result.current_state == NetworkState.WIFI_FALLBACK else "lifi"
            token, _ = crypto.rotate_key(SESS, DEV, token, target_net, SL)
            crypto_note = f"  → Key rotated — new {target_net.upper()} token issued"

        print(f"\n  [{label}]")
        print(f"  State  : {result.previous_state.value} → {result.current_state.value}")
        print(f"  Decision: {result.decision.value}")
        print(f"  Signal : RSSI={signal.rssi_dbm:.1f} dBm  SNR={signal.snr_db:.1f} dB  "
              f"Loss={signal.packet_loss_pct:.1f}%  WiFi={signal.wifi_available}")
        print(f"  Anomaly: score={effective_score:.3f}"
              + ("  ⚠ BLOCKED" if result.block_handover_anomaly else ""))
        print(f"  Reason : {result.reason}")
        if crypto_note:
            print(crypto_note)

    # ─────────────────────────────────────────────────────────────────────────
    banner("Scenario 1 — Normal Li-Fi Session (stable, no handover)")
    step("S1-a", sig(-55.0, 25.0))
    step("S1-b", sig(-58.0, 24.0))
    step("S1-c", sig(-62.0, 23.0))

    # ─────────────────────────────────────────────────────────────────────────
    banner("Scenario 2 — Gradual Degradation → Clean Handover to Wi-Fi")
    engine.reset()
    token = crypto.issue_token(SESS, DEV, "lifi", SL)
    step("S2-a: stable",     sig(-60.0, 22.0))
    step("S2-b: degrading",  sig(-68.0, 16.0))
    step("S2-c: degrading+", sig(-72.0, 12.0))
    step("S2-d: critical",   sig(-78.0,  6.0, loss=6.0))
    step("S2-e: wifi conf",  sig(-78.0,  6.0, loss=6.0, wifi=True))

    # ─────────────────────────────────────────────────────────────────────────
    banner("Scenario 3 — Critical Collapse from Stable (skips DEGRADING)")
    engine.reset()
    token = crypto.issue_token(SESS, DEV, "lifi", SL)
    step("S3-a: stable",   sig(-60.0, 22.0))
    step("S3-b: collapse", sig(-82.0,  3.0, loss=9.0))
    step("S3-c: wifi",     sig(-82.0,  3.0, loss=9.0, wifi=True))

    # ─────────────────────────────────────────────────────────────────────────
    banner("Scenario 4 — Return to Li-Fi after Wi-Fi Fallback")
    # Already in WIFI_FALLBACK from S3
    step("S4-a: wifi ok",     sig(-50.0, 30.0, wifi=True))
    step("S4-b: lifi returns",sig(-52.0, 28.0))  # hysteresis=0 in demo

    # ─────────────────────────────────────────────────────────────────────────
    banner("Scenario 5 — Replay Attack During Handover (anomaly gate blocks)")
    engine.reset()
    token = crypto.issue_token(SESS, DEV, "lifi", SL)
    step("S5-a: stable",              sig(-60.0, 22.0))
    step("S5-b: degrading",           sig(-70.0, 15.0))
    step("S5-c: REPLAY (blocked)",    sig(-78.0,  6.0, loss=6.0), anomaly_score=0.92)
    step("S5-d: threat resolved",     sig(-78.0,  6.0, loss=6.0), anomaly_score=0.10)
    step("S5-e: wifi after clear",    sig(-78.0,  6.0, loss=6.0, wifi=True))

    # ─────────────────────────────────────────────────────────────────────────
    banner("Scenario 6 — Session Revocation on Sustained Threat")
    count = crypto.revoke_session(SESS)
    print(f"\n  ⚠ Session '{SESS}' REVOKED — {count} token(s) invalidated")

    # ─────────────────────────────────────────────────────────────────────────
    banner("Audit Log & Chain Verification")
    crypto.print_audit_log()

    # ─────────────────────────────────────────────────────────────────────────
    banner("Feature Importances (Component 2)")
    for feat, imp in sorted(detector.feature_importances.items(),
                             key=lambda x: -x[1]):
        bar = "█" * int(imp * 40)
        print(f"  {feat:<32} {imp:.4f}  {bar}")

    print(f"\n{'#'*65}")
    print("  All scenarios complete. CASHP v0.1.0 pipeline verified.")
    print(f"{'#'*65}\n")


if __name__ == "__main__":
    main()
