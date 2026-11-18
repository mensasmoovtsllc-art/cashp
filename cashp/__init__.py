"""
CASHP — Context-Aware Secure Handover Protocol v0.1.0

Colorado Technical University
DCS Cybersecurity & Information Assurance
Sabastian EL-Mensah | Student ID: 30721436

Components
----------
decision_engine   — Component 1: Four-state FSM handover trigger logic
anomaly_detector  — Component 2: Random Forest adversarial event classifier
crypto_layer      — Component 3: HMAC-SHA-256 session continuity module
"""

__version__ = "0.1.0"
__author__  = "Sabastian EL-Mensah"
__email__   = "sabastian.el.mensah@gmail.com"

from .decision_engine import (
    CASHPDecisionEngine, NetworkState, SecurityLevel as DESecurityLevel,
    NetworkType, HandoverDecision, ThresholdConfig,
    SignalContext, SessionContext, EnvironmentContext, HandoverResult,
)
from .anomaly_detector import (
    CASHPAnomalyDetector, EvaluationReport,
    generate_synthetic_dataset, FEATURE_NAMES, ANOMALY_CLASSES,
)
from .crypto_layer import (
    CASHPCryptoLayer, SessionToken, SessionState, TokenState,
    SecurityLevel as CryptoSecurityLevel, AuditEntry,
)
