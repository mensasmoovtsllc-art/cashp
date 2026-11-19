# CASHP: Context-Aware Secure Handover Protocol

Sabastian EL-Mensah, DCS Cybersecurity & Information Assurance, Colorado Technical University

**Current version:** v0.2.0-dev. This is the v0.1.0 prototype (July 2026) plus Sprint 3 crypto hardening, held-out evaluation and SHAP explainability (November 2026).

![tests](https://github.com/mensasmoovtsllc-art/cashp/actions/workflows/tests.yml/badge.svg)

This repository is the **development environment** only: local Python with synthetic inputs. The formal dissertation evaluation (Runs 1–6c) will take place in the IBM SkillsBuild AI Experiential Learning Lab after IRB approval (June 2027).

```
cashp/
  decision_engine.py    Component 1: four-state FSM (IEEE 802.11bb-2023 Cl.9 thresholds, >= boundaries, anomaly gate 0.70)
  anomaly_detector.py   Component 2: Random Forest, 5 features, NORMAL + 4 attack classes
  crypto_layer.py       Component 3: HMAC-SHA-256 bridge tokens, TTL 120/300/600 s, 3 s grace, key rotation, audit chain
  test_cashp.py         Baseline suite: 65 tests (TC-DE-001–043, AD-001–008, CL-001–014)
  test_sprint3.py       Sprint 3 suite: CL-015–CL-022 plus S3-X1/S3-X2 (23 tests)
  test_explainability.py  Held-out evaluation + SHAP attribution: AD-009–AD-013 (5 tests)
  run_cashp.py          End-to-end integration demo, 6 scenarios
archive/crypto_layer_v0.1.0.py   Unmodified pre-Sprint-3 crypto layer
SIMULATOR_SPEC.md                Hybrid Li-Fi/Wi-Fi simulator spec + Sprint 4–8 plan (v0.3.0)
requirements.txt                 Pinned environment (numpy 2.2.6, scikit-learn 1.7.2, shap 0.49.1; Python 3.10–3.12)
.github/workflows/tests.yml      CI: runs all 93 tests, the demo and the mutation check on every push
tools/mutation_check.py          Confirms the Sprint 3 tests catch each defect if it is re-introduced
results/                         Raw test and demo outputs (before and after Sprint 3)
SPRINT3_TEST_REPORT.md           Defects found and fixed (D1–D5), open findings (F-1 to F-4)
```

To run:

```
cd cashp
pip install -r ../requirements.txt
python3 test_cashp.py && python3 test_sprint3.py && python3 test_explainability.py && python3 run_cashp.py
```
