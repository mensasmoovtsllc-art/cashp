# CASHP Sprint 3 Test Report: Crypto Edge-Case Hardening (CL-015 to CL-022)

**Artifact:** CASHP v0.2.0-dev, which is the original v0.1.0 code (July 2026) plus Sprint 3 hardening of `crypto_layer.py`
**Date:** November 17, 2026
**Environment:** Local Python development environment, using synthetic inputs only. This is **not** the IBM SkillsBuild AI Experiential Learning Lab. Formal evaluation (Runs 1–6c) remains post-IRB, June 2027.
**Specification:** *CASHP v0.1.0 Prototype Build & Testing Guide* (July 2026), Tables 6 and 8

---

## 1. Summary

| Item | Before (v0.1.0) | After (v0.2.0-dev) |
|---|---|---|
| Baseline suite `test_cashp.py` (TC-DE-001–043, AD-001–008, CL-001–014) | 65 / 65 PASS | **65 / 65 PASS** |
| Sprint 3 suite `test_sprint3.py`: CL-015–CL-022 plus two extra probes | **17 / 23**, with 6 failures (5 defects) | **23 / 23 PASS** (3 consecutive runs) |
| Integration demo `run_cashp.py` (6 scenarios) | Verified | Verified; audit chain intact (21 entries, as in the guide) |
| Mutation check `tools/mutation_check.py` | — | **9 / 9** re-introduced defects caught |

Only `crypto_layer.py` changed. The decision engine, anomaly detector, demo and the 65 baseline tests are untouched. The unmodified v0.1.0 crypto layer is kept at `archive/crypto_layer_v0.1.0.py`.

**Provenance note.** The original July code was recovered from `IEEE Membership/CASHP.zip`. An interim rebuild from the guide was made earlier the same day, before the zip was found. That rebuild has been discarded, and all results here come from the original code.

## 2. Defects found by Sprint 3 and fixed

| ID | Test | Priority | Defect in v0.1.0 (evidence) | Fix in v0.2.0-dev |
|---|---|---|---|---|
| D1 | CL-016b | HIGH | No locking. Concurrent issuance corrupted the tamper-evident audit chain itself: `verify_audit_chain()` reported "Chain broken at entry 5 — prev_hash mismatch", which is a false tampering alarm. | One re-entrant lock serialises every state change and audit append. |
| D2 | CL-016c | HIGH | `rotate_key()` crashed with `RuntimeError: dictionary changed size during iteration` when tokens were issued during rotation, so revocation could stop partway through a handover. | Rotation and revocation run under the lock and iterate over a snapshot. |
| D3 | CL-018a/b | MEDIUM | Legitimately revoked tokens (including grace-period and pre-generated bridge tokens) were reported as "HMAC signature invalid — token tampered". The security outcome was correct (rejected), but the audit trail recorded false tampering. | Revocation is checked before the HMAC. |
| D4 | S3-X1 (added) | HIGH | `validate_token()` verified the *stored* token looked up by `token_id` and never checked the *presented* token. A forged token that reused a genuine token_id (a value printed in audit output) was accepted. | Every presented field and the presented signature must match the issued record, using a constant-time comparison. |
| D5 | S3-X2 (added) | HIGH | After `revoke_session()` (Scenario 6, sustained threat), new tokens could still be issued for the revoked session. | Issuing or rotating on a revoked session raises `PermissionError` until the session is re-registered. |
| — | CL-022 | LOW | Revoking an unknown session was handled gracefully, but it was logged as outcome `OK`. | Logged as `FAIL — Unknown session`. Still returns 0 and never raises. |

CL-015 (grace boundary), CL-017 (expiry under load), CL-019 (audit tamper detection), CL-020 (multi-session isolation) and CL-021 (key-derivation uniqueness) all passed on the original v0.1.0 code.

## 3. Sprint 3 results by item (v0.2.0-dev)

| ID | Priority | Checks | Result |
|---|---|---|---|
| CL-015 | HIGH | Exactly at expiry is VALID; exactly at `expires_at + 3.0 s` is GRACE; `+ 3.001 s` is EXPIRED; all three TTL tiers checked | PASS |
| CL-016 | HIGH | Two simultaneous tokens; 50 threads × 20 tokens (1,000 unique IDs, chain intact); issuing while rotating, all under forced thread switching | PASS |
| CL-017 | HIGH | 1,000 tokens with TTL = 1 s are never VALID at 1.1 s (they are GRACE) and are all EXPIRED after TTL + grace; real wall-clock single-token check. See F-1 | PASS |
| CL-018 | HIGH | A token in grace is REVOKED immediately on rotation and reported as revoked; bridge tokens are also reported as revoked | PASS |
| CL-019 | MEDIUM | Corrupted hash; edit without re-hash; edit with re-hash (the next link breaks); deleted entry | PASS |
| CL-020 | HIGH | Cross-session tokens are rejected for the session reason; rotation and revocation affect only their own session | PASS |
| CL-021 | MEDIUM | Different device_ids give different keys; distinct sessions give distinct keys | PASS |
| CL-022 | LOW | Returns 0 with no exception; audit chain intact; other sessions unaffected; no phantom session record | PASS |
| S3-X1 | HIGH | Forged presented token is rejected | PASS |
| S3-X2 | HIGH | Revoked session cannot issue tokens | PASS |

## 4. Open findings for v0.2.0

**F-1. CL-017 as written conflicts with the grace rule (HIGH, design decision).**
v0.1.0 lets every token be used for TTL + 3 s (status GRACE). Under that rule, a 1-second token at 1.1 s returns GRACE, not EXPIRED as Table 8 states. The test asserts the reconciled behaviour: never VALID, and EXPIRED after TTL + grace.

*Decision:* either keep universal grace, or limit grace to tokens that are mid-handover. Limiting it matches Chapter 3's wording, "between the issuance of a bridge token and the expiration of the prior session credential", and is the more security-conservative option.

**F-2. A bridge token is issued on every LIFI_DEGRADING cycle (MEDIUM).**
`run_cashp.py` issues a new Wi-Fi bridge token every time the engine flags pre-generation. Unused bridge tokens stay live until rotation revokes them. Since D3 is fixed, they are now correctly reported as revoked.

*Recommendation for Sprint 4 integration:* reuse a live bridge token rather than issuing a new one each cycle.

**F-3. Audit-log tail truncation is not detectable (LOW, design note).**
Deleting the newest entries leaves a valid chain, because there is no external anchor.

*Recommendation:* periodically record the latest `entry_hash` outside the process, for example in the run log.

**F-4. Chapter 3 metrics mismatch (documentation).**
The original detector reproduces the guide exactly: F1 = AUC = 1.0000, 5-fold CV F1 = 0.9983 ± 0.0011, and assoc_request_timing_ms is the top feature. Chapter 3, however, cites the older May 2026 detector (F1 = 0.9967, AUC = 1.000, CV F1 = 0.9960 ± 0.0025, 15 features, binary). Align Chapter 3 with the 5-feature v0.2 detector before committee review.

## 5. How to reproduce

```
cd CASHP/cashp
pip install scikit-learn numpy
python3 test_cashp.py        # 65 baseline tests
python3 test_sprint3.py      # Sprint 3: 23 tests
python3 run_cashp.py         # 6-scenario integration demo
cd .. && python3 tools/mutation_check.py   # 9/9 defects caught
```

Raw outputs are in `results/`, including `sprint3_BEFORE_fixes_v0.1.0.txt` as evidence of the defects. The environment is recorded in `results/environment.txt`.
