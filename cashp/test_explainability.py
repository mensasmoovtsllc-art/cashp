"""
CASHP — Held-out evaluation and SHAP explainability tests (AD-009 to AD-013)
Added Nov 2026 so that Chapter 3's auditability (SHAP) and generalisation claims are
backed by code. Development environment only.

Run from the cashp/ directory:   python3 test_explainability.py
"""
import unittest

import numpy as np
from sklearn.model_selection import train_test_split

from anomaly_detector import CASHPAnomalyDetector, generate_synthetic_dataset, FEATURE_NAMES


class TestHeldOutAndExplainability(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        X, y = generate_synthetic_dataset()
        cls.Xtr, cls.Xte, cls.ytr, cls.yte = train_test_split(
            X, y, test_size=0.30, stratify=y, random_state=7)
        cls.det = CASHPAnomalyDetector()
        cls.det.train(cls.Xtr, cls.ytr)
        cls.metrics = cls.det.evaluate(cls.Xte, cls.yte)

    def test_ad009_heldout_metrics_reported(self):
        """AD-009: evaluate() reports held-out metrics on data not used for training."""
        m = self.metrics
        self.assertEqual(m["n"], len(self.yte))
        for k in ("f1_weighted", "auc_ovr", "accuracy", "detection_rate", "false_alarm_rate"):
            self.assertIn(k, m)
        self.assertGreaterEqual(m["f1_weighted"], 0.95)

    def test_ad010_explain_covers_all_features(self):
        """AD-010: explain() attributes the anomaly score to all five features."""
        e = self.det.explain(self.Xte[0])
        self.assertEqual(set(e["contributions"]), set(FEATURE_NAMES))
        self.assertIn(e["top_feature"], FEATURE_NAMES)

    def test_ad011_shap_additivity(self):
        """AD-011: base_value + sum(contributions) equals the anomaly score (SHAP local accuracy)."""
        for i in range(0, len(self.yte), 90):
            e = self.det.explain(self.Xte[i])
            self.assertAlmostEqual(e["base_value"] + sum(e["contributions"].values()),
                                   e["anomaly_score"], places=5)

    def test_ad012_attack_contributions_push_score_up(self):
        """AD-012: for detected attacks, the net SHAP contribution raises the anomaly score."""
        idx = np.where(self.yte != 0)[0][:20]
        for i in idx:
            e = self.det.explain(self.Xte[i])
            if e["anomaly_score"] > 0.7:
                self.assertGreater(sum(e["contributions"].values()), 0.0)

    def test_ad013_untrained_raises(self):
        """AD-013: evaluate() and explain() before train() raise RuntimeError."""
        d = CASHPAnomalyDetector()
        with self.assertRaises(RuntimeError):
            d.evaluate(self.Xte, self.yte)
        with self.assertRaises(RuntimeError):
            d.explain(self.Xte[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
