"""
CASHP — Context-Aware Secure Handover Protocol
Component 1: Context-Aware Decision Engine

Colorado Technical University
DCS Cybersecurity & Information Assurance
Sabastian EL-Mensah | Student ID: 30721436

Version : 0.1.0
Module  : decision_engine.py

Description
-----------
Implements a deterministic four-state finite state machine (FSM) that
interprets real-time Li-Fi / Wi-Fi telemetry and produces proactive,
security-conservative handover decisions.

State definitions
-----------------
LIFI_STABLE      : RSSI >= -65 dBm  AND  SNR >= 20 dB
LIFI_DEGRADING   : -75 dBm <= RSSI < -65 dBm  OR  10 dB <= SNR < 20 dB
HANDOVER_ACTIVE  : RSSI < -75 dBm  OR  packet_loss > 5 %
WIFI_FALLBACK    : Wi-Fi RF association confirmed

Thresholds are calibrated against IEEE 802.11bb-2023 Clause 9 MAC
parameters and TGbr ELC functional requirements (Chen, 2026; Goodson, 2026).

Boundary logic uses >= comparisons throughout (security-conservative) to
prevent oscillatory handovers — a known attack surface where rapid state
cycling can exhaust authentication token budgets.

References
----------
Chen (2026) — TGbr ELC working document, IEEE 802.11 Mentor Server
Goodson (2026) — TGbr ELC working document, IEEE 802.11 Mentor Server
IEEE Computer Society (2023) — IEEE 802.11bb-2023
Okine et al. (2022) — Hybrid application-aware VHO scheme
Farrag & Hussein (2023) — Oscillatory handover signalling overhead
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional


# ─── Enumerations ─────────────────────────────────────────────────────────────

class NetworkState(Enum):
    """The four FSM states of the CASHP decision engine."""
    LIFI_STABLE     = "LIFI_STABLE"
    LIFI_DEGRADING  = "LIFI_DEGRADING"
    HANDOVER_ACTIVE = "HANDOVER_ACTIVE"
    WIFI_FALLBACK   = "WIFI_FALLBACK"


class SecurityLevel(Enum):
    """
    Security classification that determines crypto TTL tiers
    and handover conservatism.
    """
    HIGH   = "HIGH"    # DoD SCIF-equivalent  — TTL 120 s
    MEDIUM = "MEDIUM"  # Enterprise standard  — TTL 300 s
    LOW    = "LOW"     # General enterprise   — TTL 600 s


class NetworkType(Enum):
    """Active physical network type."""
    LIFI = "LIFI"
    WIFI = "WIFI"
    TRANSITIONING = "TRANSITIONING"


class HandoverDecision(Enum):
    """Output of the decision engine for each telemetry evaluation."""
    MAINTAIN_LIFI     = "MAINTAIN_LIFI"
    PREPARE_HANDOVER  = "PREPARE_HANDOVER"
    EXECUTE_HANDOVER  = "EXECUTE_HANDOVER"
    MAINTAIN_WIFI     = "MAINTAIN_WIFI"
    RETURN_TO_LIFI    = "RETURN_TO_LIFI"


# ─── Data structures ──────────────────────────────────────────────────────────

@dataclass
class ThresholdConfig:
    """
    Configurable threshold parameters aligned with IEEE 802.11bb-2023
    Clause 9 and TGbr ELC functional requirements.

    All values represent the INCLUSIVE lower boundary for the
    corresponding stable / degrading zone (>= logic throughout).
    """
    # LIFI_STABLE boundaries (inclusive lower bounds)
    rssi_stable_dbm: float = -65.0    # dBm — IEEE 802.11bb Cl.9 reference
    snr_stable_db:   float =  20.0    # dB

    # LIFI_DEGRADING boundaries (inclusive lower bounds)
    rssi_degrading_dbm: float = -75.0  # dBm
    snr_degrading_db:   float =  10.0  # dB

    # HANDOVER trigger thresholds
    packet_loss_threshold_pct: float = 5.0    # %
    rssi_handover_dbm:         float = -75.0  # dBm (exclusive: < this → HANDOVER)

    # Hysteresis guard — minimum seconds in WIFI_FALLBACK before
    # allowing return to Li-Fi; prevents oscillatory handovers
    return_hysteresis_s: float = 3.0

    # Return-to-LiFi signal quality requirements
    rssi_return_dbm: float = -60.0   # Must exceed this to return
    snr_return_db:   float =  22.0   # Must exceed this to return


@dataclass
class SignalContext:
    """
    Real-time telemetry inputs from physical layer.
    All values are scalar measurements at the time of evaluation.
    """
    rssi_dbm:        float           # Received Signal Strength Indicator (dBm)
    snr_db:          float           # Signal-to-Noise Ratio (dB)
    packet_loss_pct: float           # Packet loss rate (%)
    wifi_available:  bool   = False  # Wi-Fi RF association detected
    ftm_active:      bool   = False  # Fine Timing Measurement active (TGbr)
    timestamp:       float  = field(default_factory=time.time)


@dataclass
class SessionContext:
    """Authentication and session state passed to the decision engine."""
    session_id:       str
    device_id:        str
    security_level:   SecurityLevel = SecurityLevel.MEDIUM
    authenticated:    bool          = True
    token_age_s:      float         = 0.0
    anomaly_score:    float         = 0.0  # 0.0–1.0 from Component 2


@dataclass
class EnvironmentContext:
    """
    Deployment environment context influencing handover conservatism.
    """
    environment_type: str = "enterprise"   # "dod_scif" | "enterprise" | "general"
    attocell_id:      str = "cell_01"
    location_id:      str = "building_01"


@dataclass
class HandoverResult:
    """
    Complete output of a single decision engine evaluation cycle.
    """
    decision:         HandoverDecision
    previous_state:   NetworkState
    current_state:    NetworkState
    signal:           SignalContext
    session:          SessionContext
    reason:           str
    initiate_token_pregeneration: bool = False
    initiate_key_rotation:        bool = False
    block_handover_anomaly:       bool = False
    timestamp:        float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (
            f"[{self.timestamp:.3f}] {self.previous_state.value} → "
            f"{self.current_state.value} | {self.decision.value} | {self.reason}"
        )


# ─── Decision Engine ──────────────────────────────────────────────────────────

class CASHPDecisionEngine:
    """
    CASHP Component 1: Context-Aware Decision Engine

    Implements the four-state FSM with security-conservative boundary
    logic. The engine is stateful: it tracks the current network state
    and the timestamp of the last Wi-Fi fallback to enforce hysteresis.

    Parameters
    ----------
    thresholds : ThresholdConfig
        Configurable threshold parameters. Defaults to IEEE 802.11bb /
        TGbr calibrated values.
    security_level : SecurityLevel
        Default security classification for sessions that do not specify
        their own level.
    """

    def __init__(
        self,
        thresholds:     ThresholdConfig = None,
        security_level: SecurityLevel   = SecurityLevel.MEDIUM,
    ) -> None:
        self.thresholds     = thresholds or ThresholdConfig()
        self.security_level = security_level
        self._state:         NetworkState = NetworkState.LIFI_STABLE
        self._wifi_entry_ts: Optional[float] = None
        self._history:       list[HandoverResult] = []

    # ── Public API ────────────────────────────────────────────────────────────

    @property
    def state(self) -> NetworkState:
        return self._state

    def evaluate(
        self,
        signal:      SignalContext,
        session:     SessionContext,
        environment: EnvironmentContext = None,
    ) -> HandoverResult:
        """
        Evaluate current telemetry and produce a handover decision.

        Transitions are triggered deterministically via >= boundary
        comparisons (security-conservative). The anomaly_score from
        Component 2 (range 0.0–1.0) can block a handover if it exceeds
        0.7, indicating a likely replay or injection attack during the
        vulnerability window.

        Parameters
        ----------
        signal      : SignalContext    — current telemetry snapshot
        session     : SessionContext   — authentication and session state
        environment : EnvironmentContext — optional deployment context

        Returns
        -------
        HandoverResult — full decision record including state transition
        """
        environment = environment or EnvironmentContext()
        previous_state = self._state

        # ── Anomaly gate: block handover under active attack ──────────────
        if session.anomaly_score >= 0.7 and self._state not in (
            NetworkState.WIFI_FALLBACK,
        ):
            result = HandoverResult(
                decision=HandoverDecision.MAINTAIN_LIFI,
                previous_state=previous_state,
                current_state=self._state,
                signal=signal,
                session=session,
                reason=(
                    f"ANOMALY BLOCK — score={session.anomaly_score:.3f} >= 0.70; "
                    "handover suspended pending threat resolution"
                ),
                block_handover_anomaly=True,
            )
            self._history.append(result)
            return result

        # ── State machine transitions ─────────────────────────────────────
        new_state, decision, reason, pre_gen, rotate = self._transition(
            signal, session
        )

        self._state = new_state

        # Track Wi-Fi entry time for hysteresis
        if new_state == NetworkState.WIFI_FALLBACK and previous_state != NetworkState.WIFI_FALLBACK:
            self._wifi_entry_ts = signal.timestamp

        result = HandoverResult(
            decision=decision,
            previous_state=previous_state,
            current_state=new_state,
            signal=signal,
            session=session,
            reason=reason,
            initiate_token_pregeneration=pre_gen,
            initiate_key_rotation=rotate,
        )
        self._history.append(result)
        return result

    def reset(self) -> None:
        """Reset FSM to initial state (LIFI_STABLE)."""
        self._state = NetworkState.LIFI_STABLE
        self._wifi_entry_ts = None

    @property
    def history(self) -> list[HandoverResult]:
        return list(self._history)

    # ── Internal FSM logic ────────────────────────────────────────────────────

    def _transition(
        self,
        sig: SignalContext,
        ses: SessionContext,
    ) -> tuple[NetworkState, HandoverDecision, str, bool, bool]:
        """
        Core FSM transition logic.

        Returns
        -------
        (new_state, decision, reason, initiate_pregeneration, initiate_rotation)
        """
        t = self.thresholds
        s = self._state

        # ── FROM LIFI_STABLE ──────────────────────────────────────────────
        if s == NetworkState.LIFI_STABLE:

            if self._is_stable(sig):
                return (
                    NetworkState.LIFI_STABLE,
                    HandoverDecision.MAINTAIN_LIFI,
                    f"Signal stable: RSSI={sig.rssi_dbm:.1f} dBm, SNR={sig.snr_db:.1f} dB",
                    False, False,
                )

            if self._is_handover_critical(sig):
                # Signal collapsed — skip DEGRADING, jump to HANDOVER_ACTIVE
                return (
                    NetworkState.HANDOVER_ACTIVE,
                    HandoverDecision.EXECUTE_HANDOVER,
                    (
                        f"Critical drop from STABLE: RSSI={sig.rssi_dbm:.1f} dBm, "
                        f"loss={sig.packet_loss_pct:.1f}% — immediate handover"
                    ),
                    False, True,
                )

            # Entered DEGRADING zone
            return (
                NetworkState.LIFI_DEGRADING,
                HandoverDecision.PREPARE_HANDOVER,
                (
                    f"Degradation detected: RSSI={sig.rssi_dbm:.1f} dBm "
                    f"(threshold {t.rssi_stable_dbm}), "
                    f"SNR={sig.snr_db:.1f} dB (threshold {t.snr_stable_db})"
                ),
                True, False,   # pre-generate bridge token now
            )

        # ── FROM LIFI_DEGRADING ───────────────────────────────────────────
        elif s == NetworkState.LIFI_DEGRADING:

            if self._is_stable(sig):
                return (
                    NetworkState.LIFI_STABLE,
                    HandoverDecision.MAINTAIN_LIFI,
                    f"Signal recovered to stable: RSSI={sig.rssi_dbm:.1f} dBm",
                    False, False,
                )

            if self._is_handover_critical(sig):
                return (
                    NetworkState.HANDOVER_ACTIVE,
                    HandoverDecision.EXECUTE_HANDOVER,
                    (
                        f"Threshold breach: RSSI={sig.rssi_dbm:.1f} dBm "
                        f"< {t.rssi_handover_dbm}, "
                        f"loss={sig.packet_loss_pct:.1f}% — executing handover"
                    ),
                    False, True,
                )

            # Still degrading
            return (
                NetworkState.LIFI_DEGRADING,
                HandoverDecision.PREPARE_HANDOVER,
                (
                    f"Sustained degradation: RSSI={sig.rssi_dbm:.1f} dBm, "
                    f"SNR={sig.snr_db:.1f} dB — token pre-generation active"
                ),
                True, False,
            )

        # ── FROM HANDOVER_ACTIVE ──────────────────────────────────────────
        elif s == NetworkState.HANDOVER_ACTIVE:

            if sig.wifi_available:
                return (
                    NetworkState.WIFI_FALLBACK,
                    HandoverDecision.EXECUTE_HANDOVER,
                    "Wi-Fi RF association confirmed — transitioning to WIFI_FALLBACK",
                    False, True,
                )

            # Wi-Fi not yet confirmed — stay in HANDOVER_ACTIVE
            return (
                NetworkState.HANDOVER_ACTIVE,
                HandoverDecision.EXECUTE_HANDOVER,
                "Awaiting Wi-Fi RF association confirmation",
                False, False,
            )

        # ── FROM WIFI_FALLBACK ────────────────────────────────────────────
        elif s == NetworkState.WIFI_FALLBACK:

            # Check hysteresis before allowing return
            if self._wifi_entry_ts is not None:
                elapsed = sig.timestamp - self._wifi_entry_ts
                if elapsed < t.return_hysteresis_s:
                    return (
                        NetworkState.WIFI_FALLBACK,
                        HandoverDecision.MAINTAIN_WIFI,
                        (
                            f"WIFI_FALLBACK — hysteresis guard active "
                            f"({elapsed:.1f}s < {t.return_hysteresis_s}s)"
                        ),
                        False, False,
                    )

            # Can return to Li-Fi if signal quality exceeds return thresholds
            if (
                sig.rssi_dbm >= t.rssi_return_dbm
                and sig.snr_db >= t.snr_return_db
                and not self._is_handover_critical(sig)
            ):
                self._wifi_entry_ts = None
                return (
                    NetworkState.LIFI_STABLE,
                    HandoverDecision.RETURN_TO_LIFI,
                    (
                        f"Li-Fi signal quality restored: RSSI={sig.rssi_dbm:.1f} dBm "
                        f">= {t.rssi_return_dbm}, SNR={sig.snr_db:.1f} dB >= {t.snr_return_db}"
                    ),
                    False, True,   # key rotation on return
                )

            return (
                NetworkState.WIFI_FALLBACK,
                HandoverDecision.MAINTAIN_WIFI,
                "Maintaining Wi-Fi — Li-Fi signal below return threshold",
                False, False,
            )

        # Should never reach here
        raise RuntimeError(f"Unknown FSM state: {s}")

    # ── Threshold helpers (>= throughout — security conservative) ─────────────

    def _is_stable(self, sig: SignalContext) -> bool:
        """True iff signal meets LIFI_STABLE thresholds."""
        t = self.thresholds
        return sig.rssi_dbm >= t.rssi_stable_dbm and sig.snr_db >= t.snr_stable_db

    def _is_handover_critical(self, sig: SignalContext) -> bool:
        """True iff signal requires immediate handover."""
        t = self.thresholds
        return (
            sig.rssi_dbm < t.rssi_handover_dbm
            or sig.packet_loss_pct > t.packet_loss_threshold_pct
        )
