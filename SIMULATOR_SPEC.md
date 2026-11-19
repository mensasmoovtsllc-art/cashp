# CASHP Hybrid Network Simulator: Specification and v0.3.0 Sprint Plan

**Status:** Draft, November 2026. Target release: CASHP v0.3.0.
**Purpose:** This simulator is the measurement instrument for the formal Chapter 3 evaluation (Runs 1–6c). It generates the telemetry, handover events and attack events that CASHP consumes, and it runs CASHP alongside three baselines on identical seeds.

> **Environment separation.** All simulator development and its verification happen in the local development environment, before IRB approval. The formal Runs 1–6c are executed only after IRB clearance and committee approval (RES865, June 2027), within the IBM SkillsBuild AI Experiential Learning Lab engagement, with this simulator as the instrument. Results from development runs are never reported as Chapter 4 findings.

## 1. Scope

| In scope | Out of scope |
|---|---|
| Indoor room with a grid of Li-Fi attocells and one or more Wi-Fi APs | Packet-level PHY or MAC emulation (no ns-3 or OMNeT++) |
| LOS optical channel, blockage, receiver orientation | Multipath and diffuse reflections (noted as a limitation) |
| Random-waypoint mobility, discrete time step | RF jamming, side channels, device compromise |
| Handover events, token lifecycle, attack injection | Cross-domain key distribution |
| CASHP plus baselines B0, B1 and B2 on the same seed | Live hardware |

## 2. Models

### 2.1 Optical channel (Komine & Nakagawa, 2004)

The model uses the LOS Lambertian channel gain:

```
H(0) = (m+1) A / (2π d²) · cos^m(φ) · Ts(ψ) · g(ψ) · cos(ψ),   0 ≤ ψ ≤ Ψc
m    = −ln 2 / ln(cos Φ½)
Pr   = H(0) · Pt
SNR  = (R · Pr)² / σ²_total
```

| Symbol | Meaning |
|---|---|
| φ | Irradiance angle |
| ψ | Incidence angle |
| Ψc | Receiver field of view |
| Φ½ | LED semi-angle |
| A | Detector area |
| Ts | Optical filter gain |
| g | Concentrator gain |
| R | Responsivity |

Default parameters are a 5 m × 5 m × 3 m room, a 2 × 2 or 3 × 3 luminaire grid, Φ½ = 60°, and FOV = 70°. These defaults must be cross-checked against the cited hybrid-network papers before the formal runs, and every value must be recorded in `params/*.yaml` with its source.

CASHP thresholds are expressed as RSSI (dBm), so the optical SNR is mapped to the decision engine's RSSI and SNR inputs through a documented affine mapping. This mapping is a modelling assumption, and Chapter 3 states it.

### 2.2 Blockage and orientation

- Blockers are vertical cylinders with random-waypoint motion. A blocked LOS path gives H(0) = 0.
- The receiver polar angle is drawn per step from a truncated Gaussian. Orientation affects ψ (Paramita et al., 2026).

### 2.3 Wi-Fi model

- RSSI uses log-distance path loss with log-normal shadowing.
- Wi-Fi always provides coverage, so it is the fallback (Wu & O'Brien, 2022).
- Association delay is drawn from a configurable distribution.

### 2.4 Mobility

- Random waypoint: speed U[0.5, 1.5] m/s, pause U[0, 5] s, time step Δt = 50 ms.
- Each seed fixes the trace.

### 2.5 Handover methods (paired on every seed)

| ID | Method | Authentication behaviour on vertical handover |
|---|---|---|
| CASHP | v0.3.0 pipeline | Decision engine, then detector gate, then bridge token with TTL, grace and rotation |
| B0 | Unprotected | Re-associate with no continuity. This is the latency reference. |
| B1 | Full 802.1X/EAP | Full re-authentication. Delay is drawn from a sourced distribution. |
| B2 | Fast transition | 802.11 FT-style cached-key handshake. Delay is drawn from a sourced distribution. |

The B1 and B2 delay parameters must each cite a published measurement. Record the source in `params/baselines.yaml`.

### 2.6 Attack injection

| Class | In training? | Variants |
|---|---|---|
| Replay | Yes | Delay range used in training |
| Replay (out-of-range) | No | Longer delays |
| Slow-rate replay | **No (fully held out)** | Low-rate replays spread across several handovers |
| Session injection | Yes | |
| Rogue AP association | Yes, plus an out-of-range timing variant | |
| Session fixation | Yes | |

Each event writes a ground-truth label to the log. The IRR counts an attack as blocked only if no forged, replayed or fixated credential is accepted.

## 3. Outputs and logging

- `runs/<run_id>/<method>/<seed>.jsonl` holds one record per step and per event. Fields: time, position, link state, RSSI, SNR, FSM state, detector score, SHAP top feature, token operations, attack label and outcome.
- `runs/<run_id>/manifest.json` records the git commit, parameter file hash, seeds and package versions.
- `analysis/compute_metrics.py` derives ACR, session persistence, IRR, latency, F1 and AUC exactly as Chapter 3 defines them.
- `analysis/stats.py` runs bootstrap CIs (10,000 resamples), Wilcoxon signed-rank tests paired by seed, rank-biserial r, the Holm correction and rule-of-three bounds.

## 4. Simulator verification (before any formal run)

| ID | Check | Pass condition |
|---|---|---|
| SV-01 | Pr vs distance on the LED axis | Matches the analytical H(0) within 1e-9 |
| SV-02 | Pr vs incidence angle | Equals 0 beyond the FOV; monotone within it |
| SV-03 | Blockage | Pr = 0 when the segment intersects a blocker |
| SV-04 | Determinism | Same seed and parameters give byte-identical logs |
| SV-05 | Seed independence | Training and evaluation seed sets are disjoint (asserted) |
| SV-06 | Baseline sanity | B0 latency is less than or equal to B2, which is less than or equal to B1, under default parameters |
| SV-07 | Metric recomputation | Metrics recomputed from a hand-built 10-event log match the expected values |

## 5. Sprint plan

| Sprint | Window (2026–27) | Deliverables | Exit criteria |
|---|---|---|---|
| **4: Prototype fixes** | Nov 23 – Dec 6 | Decide F-1 (grace only during handover, which is recommended) and fix F-2 (one bridge token per degradation episode). Set detector inference `n_jobs=1` (about 3 ms vs about 30 ms per event). Make the F-3 audit-tail anchor optional. | All tests are green in CI. New tests cover F-1 and F-2. Mutation check passes. |
| **5: Simulator core** | Dec 7 – Jan 10 | `sim/channel.py`, `sim/mobility.py`, `sim/wifi.py`, `sim/blockage.py`, `params/default.yaml`, and SV-01 to SV-04 | SV-01 to SV-04 pass. Every parameter in `params/*.yaml` has a cited source. |
| **6: Integration and baselines** | Jan 11 – Feb 7 | `sim/runner.py`, CASHP adapter, B0/B1/B2 models, attack injector, JSONL logging, manifest | SV-05 to SV-07 pass. A dry run (5 seeds, Runs 1–5) completes. |
| **7: Analysis pipeline** | Feb 8 – Mar 7 | `analysis/compute_metrics.py` and `analysis/stats.py`. Retrain the detector on simulator training seeds. | Metrics are reproducible from logs. Statistics are unit-tested on synthetic inputs. |
| **8: Freeze v1.0 candidate** | Mar 8 – Apr 4 | Calibrate thresholds against TGbr, write the Run 6c checklist, tag v1.0-rc, and lock the evaluation protocol | The committee-ready protocol matches Chapter 3. |
| Formal evaluation | After IRB (June 2027) | Runs 1–6c, at least 30 seeds each, within the SkillsBuild Lab engagement | Results feed Chapter 4. |

Dry runs in Sprints 6–8 use development seeds only and are not reported as findings.

## References

- Komine, T., & Nakagawa, M. (2004). Fundamental analysis for visible-light communication system using LED lights. *IEEE Transactions on Consumer Electronics, 50*(1), 100–107. https://doi.org/10.1109/TCE.2004.1277847
- Paramita, S., Rawat, A., & Bohara, V. A. (2026). Adaptive link selection and handover in orientation-aware hybrid Li-Fi/Wi-Fi networks. *IEEE Networking Letters.* https://doi.org/10.1109/LNET.2026.3670370
- Wu, X., & O'Brien, D. C. (2022). QoS-driven load balancing in hybrid LiFi and WiFi networks. *IEEE Transactions on Wireless Communications, 21*(4), 2136–2146. https://doi.org/10.1109/TWC.2021.3109716
