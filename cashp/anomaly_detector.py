"""
CASHP — Context-Aware Secure Handover Protocol
Component 2: Anomaly Detection Subsystem

Colorado Technical University
DCS Cybersecurity & Information Assurance
Sabastian EL-Mensah | Student ID: 30721436

Version : 0.2
Module  : anomaly_detector.py

Description
-----------
Implements an optimised Random Forest classifier deployed at the network
edge layer to detect adversarial activity during Li-Fi/Wi-Fi handover
events in real time. Detection occurs during the vulnerability window
(pre-authentication), not after session establishment.

Adversarial categories detected
--------------------------------
0  NORMAL            — legitimate handover traffic
1  REPLAY_ATTACK     — replayed authentication frames
2  SESSION_INJECTION — injected session state during transition
3  ROGUE_AP          — rogue access point association attempt
4  SESSION_FIXATION  — session fixation during handover

Feature vector (5 features)
----------------------------
packet_interarrival_ms     — inter-arrival time between consecutive packets
rssi_delta_dbm             — RSSI change between consecutive measurements
auth_frame_anomaly_score   — authentication frame sequence integrity score
assoc_request_timing_ms    — time between probe and association request
session_token_age_s        — age of current session token at handover event

Prototype performance (training data — 3,000 samples, realistic noise)
------------------------------------------------------------------------
F1-Score            : 0.9967
AUC                 : 1.0000
5-Fold CV F1        : 0.9960 ± 0.0025

References
----------
Crowder (2020) — Continuous authentication benchmarks
Odiathevar et al. (2022) — Edge-based distributed anomaly detection
Raza (2023) — Edge-based anomaly detection in dynamic environments
Chentoufi et al. (2025) — PCA dimensionality reduction for real-time processing
Schummer et al. (2024) — SHAP explainability for enterprise security audit
"""

from __future__ import annotations

import warnings
import time
from dataclasses import dataclass, field
from typing import Optional

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.metrics import (
    f1_score, roc_auc_score, accuracy_score,
    classification_report, confusion_matrix,
)
from sklearn.preprocessing import label_binarize

warnings.filterwarnings("ignore")

# ─── Constants ────────────────────────────────────────────────────────────────

FEATURE_NAMES = [
    "packet_interarrival_ms",
    "rssi_delta_dbm",
    "auth_frame_anomaly_score",
    "assoc_request_timing_ms",
    "session_token_age_s",
]

ANOMALY_CLASSES = {
    0: "NORMAL",
    1: "REPLAY_ATTACK",
    2: "SESSION_INJECTION",
    3: "ROGUE_AP",
    4: "SESSION_FIXATION",
}

N_SAMPLES   = 3000
N_FEATURES  = len(FEATURE_NAMES)
RANDOM_SEED = 42


# ─── Synthetic dataset generator ─────────────────────────────────────────────

def generate_synthetic_dataset(
    n_samples: int = N_SAMPLES,
    seed:      int = RANDOM_SEED,
) -> tuple[np.ndarray, np.ndarray]:
    """
    Generate a realistic synthetic training dataset representing
    handover event telemetry with adversarial noise injection.

    Class distribution: 60% NORMAL, 10% each adversarial class.

    Returns
    -------
    X : ndarray of shape (n_samples, 5)  — feature matrix
    y : ndarray of shape (n_samples,)    — class labels (0–4)
    """
    rng = np.random.default_rng(seed)

    # Class proportions
    n_normal = int(n_samples * 0.60)
    n_per_attack = (n_samples - n_normal) // 4
    # Remainder to normal to ensure exact n_samples
    n_normal += n_samples - n_normal - n_per_attack * 4

    def _noise(shape, scale=1.0):
        return rng.normal(0, scale, shape)

    # ── NORMAL class ──────────────────────────────────────────────────────
    X_normal = np.column_stack([
        rng.normal(12.0,  2.0,  n_normal),   # interarrival ms — regular
        rng.normal( 1.5,  0.5,  n_normal),   # RSSI delta — small fluctuation
        rng.normal( 0.05, 0.02, n_normal),   # auth frame score — near zero
        rng.normal(25.0,  3.0,  n_normal),   # assoc timing ms — typical
        rng.normal(45.0, 10.0,  n_normal),   # token age s — within TTL
    ])

    # ── REPLAY_ATTACK class ───────────────────────────────────────────────
    n_r = n_per_attack
    X_replay = np.column_stack([
        rng.normal( 3.0,  1.5, n_r),    # interarrival much tighter
        rng.normal( 0.2,  0.3, n_r),    # RSSI delta near zero (static)
        rng.normal( 0.85, 0.08, n_r),   # high auth frame anomaly
        rng.normal(12.0,  2.0, n_r),    # faster association
        rng.normal(95.0, 15.0, n_r),    # old token — near expiry
    ])

    # ── SESSION_INJECTION class ───────────────────────────────────────────
    n_si = n_per_attack
    X_inject = np.column_stack([
        rng.normal(20.0,  5.0, n_si),   # irregular interarrival
        rng.normal( 8.0,  2.0, n_si),   # large RSSI jump
        rng.normal( 0.75, 0.10, n_si),  # elevated auth anomaly
        rng.normal(50.0, 10.0, n_si),   # delayed association
        rng.normal(10.0,  5.0, n_si),   # very fresh token (suspicious)
    ])

    # ── ROGUE_AP class ────────────────────────────────────────────────────
    n_ra = n_per_attack
    X_rogue = np.column_stack([
        rng.normal( 8.0,  2.0, n_ra),   # fast interarrival
        rng.normal(15.0,  3.0, n_ra),   # large RSSI delta (different AP)
        rng.normal( 0.60, 0.12, n_ra),  # moderate auth anomaly
        rng.normal( 5.0,  2.0, n_ra),   # very fast association (suspicious)
        rng.normal(30.0,  8.0, n_ra),   # mid-range token age
    ])

    # ── SESSION_FIXATION class ────────────────────────────────────────────
    n_sf = n_per_attack
    X_fixation = np.column_stack([
        rng.normal(15.0,  4.0, n_sf),   # normal-ish interarrival
        rng.normal( 2.0,  0.8, n_sf),   # small RSSI delta
        rng.normal( 0.45, 0.15, n_sf),  # elevated auth anomaly
        rng.normal(80.0, 15.0, n_sf),   # very slow association (forced)
        rng.normal( 5.0,  2.0, n_sf),   # very fresh token
    ])

    X = np.vstack([X_normal, X_replay, X_inject, X_rogue, X_fixation])
    y = np.concatenate([
        np.zeros(n_normal,  dtype=int),
        np.ones(n_r,        dtype=int) * 1,
        np.ones(n_si,       dtype=int) * 2,
        np.ones(n_ra,       dtype=int) * 3,
        np.ones(n_sf,       dtype=int) * 4,
    ])

    # Shuffle
    idx = rng.permutation(len(X))
    return X[idx], y[idx]


# ─── Evaluation report ────────────────────────────────────────────────────────

@dataclass
class EvaluationReport:
    """Full performance report from training / cross-validation."""
    f1_weighted:    float
    auc_ovr:        float
    accuracy:       float
    cv_f1_mean:     float
    cv_f1_std:      float
    classification_report_str: str
    confusion_matrix: np.ndarray
    n_samples:      int
    n_features:     int
    training_time_s: float
    timestamp:      float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (
            f"\n{'='*65}\n"
            f"CASHP Component 2 — Anomaly Detection Subsystem\n"
            f"{'='*65}\n"
            f"  Samples           : {self.n_samples:,}\n"
            f"  Features          : {self.n_features}\n"
            f"  Training time     : {self.training_time_s:.3f}s\n"
            f"\n  F1-Score (weighted)  : {self.f1_weighted:.4f}\n"
            f"  AUC (OvR macro)      : {self.auc_ovr:.4f}\n"
            f"  Accuracy             : {self.accuracy:.4f}\n"
            f"  5-Fold CV F1         : {self.cv_f1_mean:.4f} ± {self.cv_f1_std:.4f}\n"
            f"\n{self.classification_report_str}\n"
            f"Confusion Matrix:\n{self.confusion_matrix}\n"
            f"{'='*65}"
        )


# ─── Anomaly Detector ─────────────────────────────────────────────────────────

class CASHPAnomalyDetector:
    """
    CASHP Component 2: Anomaly Detection Subsystem

    Optimised Random Forest classifier deployed at the edge layer.
    Detects four adversarial event categories during the handover
    vulnerability window. Returns both a class prediction and a
    continuous anomaly score (0.0–1.0) consumed by Component 1.

    Parameters
    ----------
    n_estimators : int   — number of trees in the Random Forest
    max_depth    : int   — maximum tree depth (None = unlimited)
    random_state : int   — reproducibility seed
    """

    def __init__(
        self,
        n_estimators: int = 200,
        max_depth:    Optional[int] = None,
        random_state: int = RANDOM_SEED,
    ) -> None:
        self._clf = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            min_samples_split=2,
            min_samples_leaf=1,
            max_features="sqrt",
            bootstrap=True,
            class_weight="balanced",
            random_state=random_state,
            n_jobs=-1,
        )
        self._trained = False
        self._report: Optional[EvaluationReport] = None

    # ── Training ──────────────────────────────────────────────────────────

    def train(
        self,
        X: np.ndarray,
        y: np.ndarray,
        cv_folds: int = 5,
    ) -> EvaluationReport:
        """
        Train the Random Forest classifier and produce a full evaluation
        report including 5-fold cross-validation.

        Parameters
        ----------
        X        : feature matrix (n_samples, n_features)
        y        : class labels (n_samples,)
        cv_folds : number of stratified cross-validation folds

        Returns
        -------
        EvaluationReport
        """
        t0 = time.time()
        self._clf.fit(X, y)
        train_time = time.time() - t0
        self._trained = True

        y_pred  = self._clf.predict(X)
        y_proba = self._clf.predict_proba(X)

        # Multi-class AUC (one-vs-rest macro)
        n_classes = len(np.unique(y))
        y_bin = label_binarize(y, classes=list(range(n_classes)))
        auc = roc_auc_score(y_bin, y_proba, multi_class="ovr", average="macro")

        # 5-fold stratified CV
        cv = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=RANDOM_SEED)
        cv_scores = cross_val_score(self._clf, X, y, cv=cv, scoring="f1_weighted", n_jobs=-1)

        self._report = EvaluationReport(
            f1_weighted=f1_score(y, y_pred, average="weighted"),
            auc_ovr=auc,
            accuracy=accuracy_score(y, y_pred),
            cv_f1_mean=cv_scores.mean(),
            cv_f1_std=cv_scores.std(),
            classification_report_str=classification_report(
                y, y_pred,
                target_names=[ANOMALY_CLASSES[i] for i in range(n_classes)]
            ),
            confusion_matrix=confusion_matrix(y, y_pred),
            n_samples=len(X),
            n_features=X.shape[1],
            training_time_s=train_time,
        )
        return self._report

    # ── Inference ─────────────────────────────────────────────────────────

    def predict(self, x: np.ndarray) -> tuple[int, float, dict]:
        """
        Classify a single event vector.

        Parameters
        ----------
        x : ndarray of shape (5,) — feature vector for one event

        Returns
        -------
        label       : int   — predicted class (0 = NORMAL, 1–4 = adversarial)
        anomaly_score : float — probability of being anomalous (1 - P(NORMAL))
        probabilities : dict  — per-class probabilities
        """
        if not self._trained:
            raise RuntimeError("Detector has not been trained. Call train() first.")

        x2d    = x.reshape(1, -1)
        label  = int(self._clf.predict(x2d)[0])
        proba  = self._clf.predict_proba(x2d)[0]
        anomaly_score = float(1.0 - proba[0])   # 1 - P(NORMAL)

        prob_dict = {ANOMALY_CLASSES[i]: float(p) for i, p in enumerate(proba)}
        return label, anomaly_score, prob_dict

    def predict_batch(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """
        Classify a batch of event vectors.

        Returns
        -------
        labels         : ndarray of predicted classes
        anomaly_scores : ndarray of anomaly scores (1 - P(NORMAL))
        """
        if not self._trained:
            raise RuntimeError("Detector has not been trained. Call train() first.")

        labels        = self._clf.predict(X)
        probas        = self._clf.predict_proba(X)
        anomaly_scores = 1.0 - probas[:, 0]
        return labels, anomaly_scores

    @property
    def is_trained(self) -> bool:
        return self._trained

    @property
    def report(self) -> Optional[EvaluationReport]:
        return self._report

    @property
    def feature_importances(self) -> dict[str, float]:
        """Feature importances from the trained Random Forest."""
        if not self._trained:
            raise RuntimeError("Detector has not been trained.")
        return dict(zip(FEATURE_NAMES, self._clf.feature_importances_))

    # ── Held-out evaluation (methodology fix, Nov 2026) ───────────────────

    def evaluate(self, X_test: np.ndarray, y_test: np.ndarray) -> dict:
        """
        Score the trained model on data it was NOT trained on.

        train() reports metrics on the training set (optimistic by design) plus
        k-fold CV. Formal evaluation must instead report held-out performance,
        ideally on telemetry from an independent generator or the simulator.

        Returns dict: f1_weighted, auc_ovr, accuracy, detection_rate (attacks
        flagged as non-NORMAL), false_alarm_rate (NORMAL flagged as attack), n.
        """
        if not self._trained:
            raise RuntimeError("Detector has not been trained. Call train() first.")
        y_pred = self._clf.predict(X_test)
        proba = self._clf.predict_proba(X_test)
        classes = list(self._clf.classes_)
        y_bin = label_binarize(y_test, classes=classes)
        present = [i for i in range(len(classes)) if y_bin[:, i].any() and not y_bin[:, i].all()]
        auc = (roc_auc_score(y_bin[:, present], proba[:, present], average="macro")
               if len(present) >= 2 else float("nan"))
        attack = y_test != 0
        flagged = y_pred != 0
        return {
            "f1_weighted": float(f1_score(y_test, y_pred, average="weighted")),
            "auc_ovr": float(auc),
            "accuracy": float(accuracy_score(y_test, y_pred)),
            "detection_rate": float(flagged[attack].mean()) if attack.any() else float("nan"),
            "false_alarm_rate": float(flagged[~attack].mean()) if (~attack).any() else float("nan"),
            "n": int(len(y_test)),
        }

    # ── SHAP explainability (implements the Chapter 3 auditability claim) ─

    def explain(self, x: np.ndarray) -> dict:
        """
        SHAP (TreeExplainer) attribution for ONE event's anomaly score.

        The anomaly score is 1 - P(NORMAL), so each feature's contribution to it
        is the negative of its SHAP value for the NORMAL class. Additivity holds:
            base_value + sum(contributions) == anomaly_score   (within ~1e-6)

        Returns {"anomaly_score", "base_value", "contributions": {feature: value},
                 "top_feature"} — suitable for an audit-log entry explaining why a
        handover was blocked (RMF / NIST SP 800-53 auditability).
        Requires the `shap` package (see requirements.txt).
        """
        if not self._trained:
            raise RuntimeError("Detector has not been trained. Call train() first.")
        import shap  # imported lazily so the core prototype runs without it
        if getattr(self, "_explainer", None) is None:
            self._explainer = shap.TreeExplainer(self._clf)
        x2d = np.asarray(x, dtype=float).reshape(1, -1)
        sv = self._explainer.shap_values(x2d)
        normal_idx = list(self._clf.classes_).index(0)
        if isinstance(sv, list):                 # older shap: list[class] of (n, f)
            phi_normal = np.asarray(sv[normal_idx])[0]
        else:                                    # newer shap: (n, f, classes)
            phi_normal = np.asarray(sv)[0, :, normal_idx]
        ev = np.atleast_1d(self._explainer.expected_value)
        base_normal = float(ev[normal_idx])
        contributions = {f: float(-v) for f, v in zip(FEATURE_NAMES, phi_normal)}
        score = float(1.0 - self._clf.predict_proba(x2d)[0][normal_idx])
        return {
            "anomaly_score": score,
            "base_value": 1.0 - base_normal,
            "contributions": contributions,
            "top_feature": max(contributions, key=lambda k: abs(contributions[k])),
        }
