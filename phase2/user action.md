# User Action Checklist (Phase 2)

This file tracks every action, confirmation, or manual step needed from **you** so nothing gets missed. I will update it as we complete each task.

---

## 1. Needed From You Now (Before Executing Tasks 2–4)

- [ ] **Task 1 review (optional):** Read Section 3 of [`phase2/SETTINGS.md`](./SETTINGS.md) and decide:
  - Keep existing code bugs **as-is** for an unmodified baseline evaluation? *(Recommended if your paper reports the system as originally built.)*
  - **Or** fix specific bugs first (e.g., duplicate POST to `/api/detections/live-flow`, late-override mismatch in `create_live_payload()`/`send_flow_to_backend()`, `syncCsvToMongo()` ignoring `attack_type`, `aiThreshold` not enforced)?
  
- [ ] **Task 1 git state:** Review `git status -s` (Task 1 files appeared staged after editing). Commit when ready, or run `git restore --staged .` if you want them unstaged.

- [ ] **Task 4 optional question (`icmp_flood_test.py`):** On Windows, `ping -n 30 -w 500` sends ~1 echo/second, which is slower than `ICMP_FLOOD_THRESHOLD = 20 / 3.0s`. Let me know if you run the attacker from Linux/phone or want to keep `icmp_flood_test.py` as-is.


- [ ] **Task 3 optional setting:** Confirm grace window for `analyze_live.py` (default proposed: `5.0`s after each run's `end_time` to catch flows exported after `FLOW_TIMEOUT = 3.0`s + `1.0`s polling delay).

---

## 2. Upcoming Actions (After Tasks 2–4 Are Built)

- [ ] **Task 2 — Install `matplotlib` (needed for confusion matrix PNG):** My automatic `pip install matplotlib` hit an SSL certificate verification error (`SSLCertVerificationError`) on your current network/proxy, so I did **not** bypass SSL. On a network without that SSL block (or once your proxy certificate is configured), run:
  `ids\.venv\Scripts\python.exe -m pip install matplotlib`
  Then generate the PNG in ~1 second from the saved metrics JSON:
  `ids\.venv\Scripts\python.exe phase2\eval_cicids.py --plot-from-metrics phase2\results\cicids_metrics.json`

- [ ] **Task 2 — Run full CICIDS2017 offline evaluation** (measured local CPU speed: ~803 rows/s with `batch_size=1024`, ~55–65 min for all ~2.83M rows across 8 CSVs; run when your PC is plugged in or tell me to launch it in the background):
  `ids\.venv\Scripts\python.exe phase2\eval_cicids.py --data-path ids\data --output-dir phase2\results`
  Outputs: `phase2/results/cicids_predictions.csv`, `phase2/results/cicids_metrics.json`, and (once `matplotlib` is installed) `phase2/results/cicids_confusion_matrix.png`.

- [ ] **Task 2 — Note ML provenance in your IEEE paper:** Disclose that the pretrained 1D-CNN models (`cnn1d_binary.pth`, `cnn1d_attacks_only.pth`), `scaler.pkl`, `label_encoder_attacks.pkl`, and `ids/app.py` come from an external Hugging Face repository whose exact training specs and train/test split are unknown (do not claim verified unseen test-set performance unless you also know the split).
- [ ] **Task 3 — Check your PC's current hotspot IP each session** (since it changes across hotspots) and pass it via `--target <ip>` to attack scripts and record it in `phase2/run_log.csv`.

- [ ] **Task 3 — Collect live attack runs & fill `phase2/run_log.csv`:**
  - Use timestamp format `YYYY-MM-DDTHH:MM:SS` (local PC clock, matching `ids/Outputs/output-DD-MM-YY.csv`).
  - Run each of the 6 attacks (`PortScan`, `BruteForce`, `HTTP DoS`, `TCP Connection Flood`, `UDP Flood`, `ICMP Flood`) multiple times if possible, recording `run_id`, `attack`, `attacker_ip`, `target_ip`, `start_time`, `end_time`, `notes`.
  - Include at least one normal-traffic baseline session with `attack = NORMAL` (recommended: 30–60 min of normal browsing/app use) so false alarms per hour can be measured.
  - Record start/end times on the **same PC clock** running `flow_cat.py` (avoid clock skew between attacker and defender).


- [ ] **Task 3 — Freeze raw flow exports:** Copy the finished daily CSVs from `ids/Outputs/` into `phase2/raw/` and treat them as **read-only** (never edit raw CSVs).


- [ ] **Task 3 — Run `phase2/analyze_live.py`** against `phase2/raw/` and `phase2/run_log.csv` to generate `phase2/results/live_metrics.csv` and `phase2/results/live_summary.md`.

- [ ] **Task 4 — Test safely:** Verify attack scripts only target your private lab machine/VM and never run against public IPs or unauthorized networks.

---

## 3. Completed Actions

- [x] Provided Task 1–4 requirements (`work to do.txt`).
- [x] Requested Task 1 execution — completed (`phase2/config.json` and `phase2/SETTINGS.md` created; Python & Node defaults verified).
- [x] Requested `task2 plan.md`, `task3 plan.md`, `task4 plan.md`, and `user action.md` — created inside `phase2/`.
- [x] Confirmed ML provenance (external Hugging Face repo; exact training specs/split unknown), `Web Attack` label normalization, terminal-based CICIDS2017 evaluation, dynamic mobile hotspot IPs (private-only guard + `--target`), and to wait before executing Tasks 2–4.
- [x] Requested Task 2 execution — `phase2/eval_cicids.py` created, parity-verified against `ids/app.py` (0 mismatches), and smoke-tested on real CSVs.
