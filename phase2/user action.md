# User Action Checklist (Phase 2)

This file tracks every action, confirmation, or manual step needed from **you** so nothing gets missed. I will update it as we complete each task.

---

## 1. Needed From You Now (Before Executing Tasks 2–4)

- [ ] **Task 1 review (optional):** Read Section 3 of [`phase2/SETTINGS.md`](./SETTINGS.md) and decide:
  - Keep existing code bugs **as-is** for an unmodified baseline evaluation? *(Recommended if your paper reports the system as originally built.)*
  - **Or** fix specific bugs first (e.g., duplicate POST to `/api/detections/live-flow`, late-override mismatch in `create_live_payload()`/`send_flow_to_backend()`, `syncCsvToMongo()` ignoring `attack_type`, `aiThreshold` not enforced)?
- [ ] **Task 1 git state:** Review `git status -s` (Task 1 files appeared staged after editing). Commit when ready, or run `git restore --staged .` if you want them unstaged.
- [ ] **Task 2 input path:** Confirm whether `phase2/eval_cicids.py` should default to `ids/data/` (all 8 `*.pcap_ISCX.csv` files are already present there) or a different folder path.
- [ ] **Task 2 encoding note:** Confirm whether `Web Attack` label variants (the saved `label_encoder_attacks.pkl` stores `\ufffd` in `'Web Attack  Brute Force'`, `'Web Attack  Sql Injection'`, `'Web Attack  XSS'`) should use an explicit, logged normalization map to match the CICIDS2017 CSVs (and still report any other unmapped labels without dropping them).
- [ ] **Task 4 private network allowlist (REQUIRED before Task 4):** Specify the exact private IP address(es) or CIDR subnet(s) that `ids/attack/` scripts are allowed to target (e.g., `172.16.12.190/32`, `192.168.43.31/32`, or `192.168.43.0/24`). Currently all 6 attack scripts hardcode `172.16.12.190` (with `192.168.43.31` commented out in two scripts).
- [ ] **Task 4 optional question (`icmp_flood_test.py`):** On Windows, `ping -n 30 -w 500` sends ~1 echo/second, which will likely **not** trigger `ICMP_FLOOD_THRESHOLD = 20 / 3.0s`. Let me know if you run the attacker from Linux/phone or want to keep `icmp_flood_test.py`'s packet rate as-is.
- [ ] **Task 3 optional setting:** Confirm grace window for `analyze_live.py` (default proposed: `5.0`s after each run's `end_time` to catch flows exported after `FLOW_TIMEOUT = 3.0`s + `1.0`s polling delay).

---

## 2. Upcoming Actions (After Tasks 2–4 Are Built)

- [ ] **Task 2 — Run full CICIDS2017 offline evaluation** (exact command will be added to `phase2/README.md`) and verify `phase2/results/cicids_predictions.csv`, `phase2/results/cicids_metrics.json`, and `phase2/results/cicids_confusion_matrix.png`.
- [ ] **Task 2 — Check train/test split provenance:** Note for your IEEE paper whether the evaluated CICIDS2017 CSVs overlap with the model's training data (we have not found saved train/test split indices in the repo).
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
