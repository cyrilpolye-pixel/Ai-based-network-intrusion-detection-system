# User Action Checklist (Phase 2)

Actionable steps and confirmations needed from **you**. Completed engineering history lives in [`PHASE2_LOG.md`](./PHASE2_LOG.md); settings and audit status live in [`SETTINGS.md`](./SETTINGS.md).

---

## 1. Quick Confirmations (Optional, Before Tasks 3 & 4)

- [ ] **Task 3 — Grace window:** Confirm default `--grace-seconds` for `analyze_live.py` (proposed: `5.0`s after each run's `end_time` to catch flows flushed after `FLOW_TIMEOUT = 3.0`s + `1.0`s poll delay).
- [ ] **Task 4 — `icmp_flood_test.py`:** Keep Windows `ping -n 30 -w 500` (~1 pkt/s, slower than `ICMP_FLOOD_THRESHOLD = 20 / 3.0s`) as-is, or adjust it when running Task 4?
- [ ] **Task 4 — `http_dos_test.py`:** Switch to `requests.Session()` (keep-alive) so it tests pure `HTTP DoS` without also triggering `TCP Connection Flood` (40 fresh SYNs in ~2.0s), or keep as-is?

---

## 2. Manual Steps You Need to Run

### Task 2 — Offline CICIDS2017 Evaluation
- [ ] Run the full 8-CSV evaluation from `C:\Users\anna\projects\ainids` (~55–65 min on CPU; exact command in [`task2 plan.md`](./task2%20plan.md)) to generate `phase2/results/cicids_predictions.csv`, `cicids_metrics.json`, and `cicids_confusion_matrix.png`.

- [ ] In your IEEE paper, include the external Hugging Face ML provenance disclosure from [`PHASE2_LOG.md`](./PHASE2_LOG.md#report-notes--methodological-disclosures).

### Task 3 — Live Attack & Baseline Collection *(after `run_log.csv` and `analyze_live.py` are built)*
- [ ] Before starting a fresh live test batch, optionally click **Clear All MongoDB Data** in Settings (keeps your user account, settings, and `ids/Outputs/*.csv`).
- [ ] Check your PC's current hotspot IP each session, pass it via `--target <ip>`, and record it in `phase2/run_log.csv`.
- [ ] Run all 6 attacks (`PortScan`, `BruteForce`, `HTTP DoS`, `TCP Connection Flood`, `UDP Flood`, `ICMP Flood`) plus at least one `attack = NORMAL` session (30–60 min recommended for false alarms/hour). Use local PC timestamps (`YYYY-MM-DDTHH:MM:SS`) on the same PC running `flow_cat.py`.
- [ ] Copy completed daily CSVs from `ids/Outputs/` into `phase2/raw/` and treat them as **read-only** (never edit raw CSVs).
- [ ] Run `phase2/analyze_live.py` against `phase2/raw/` and `phase2/run_log.csv` to produce `phase2/results/live_metrics.csv` and `phase2/results/live_summary.md`.

### Task 4 — Safety Verification *(after safety guard is built)*
- [ ] Ensure simulation scripts are only ever pointed at your own private test device/VM (never public IPs or unauthorized networks).
