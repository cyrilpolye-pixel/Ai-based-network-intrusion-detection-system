# Task 3 Plan: Live Attack Test Tooling

## Goal
Create reproducible ground-truth logging and offline analysis tooling for live AI-NIDS runs:
- `phase2/run_log.csv` (blank header template for the user to fill in manually per run)
- `phase2/analyze_live.py` (reads daily flow CSV exports + `run_log.csv`, compares **CNN only**, **behavioural only**, and **hybrid (final label)**, plus a **normal-traffic session mode** reporting false alarms per hour)
- Outputs saved to `phase2/results/live_metrics.csv` and `phase2/results/live_summary.md`

## Scope & Rules
- Do **not** modify existing project code (`ids/flow_cat.py`, `backend/`, etc.).
- Use **only measured data** from actual daily flow CSV exports (`ids/Outputs/output-DD-MM-YY.csv` or read-only copies in `phase2/raw/`). Never generate, estimate, or fill in numbers.
- Never edit raw flow CSVs after they are written.

## Verified Repository Facts
- **Daily flow CSV location:** `ids/Outputs/` (existing files: `output-30-09-26.csv`, `output-04-10-26.csv`, `output-06-10-26.csv`, `output-07-10-26.csv`, `output-11-10-26.csv`).
- **Exact CSV schema** (verified from `ids/flow_cat.py` and `ids/Outputs/output-11-10-26.csv`):
  - Metadata: `timestamp`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`
  - 78 feature columns (`FEATURE_NAMES`)
  - Result columns:
    - `prediction` = **raw CNN prediction** (`BENIGN`, an attack class name, or `UNKNOWN` on ML API error)
    - `attack_type` = **final hybrid label** (behavioral override if triggered, otherwise CNN prediction)
    - `confidence` = CNN confidence only (`0` on `UNKNOWN`)
    - `detection_method` = `"CNN"` or `"Behavioral <AttackName> Detection"`
- **Timestamp format in daily CSVs:** ISO-8601 local time to second precision, e.g., `2026-10-11T22:37:43` (`datetime.now().isoformat(timespec="seconds")`), recorded **at flow export time** (after `FLOW_TIMEOUT = 3.0`s + up to `1.0`s poll delay — i.e., ~3–4s after the last packet of the flow!).
- **Important nuance from Task 1 (`phase2/SETTINGS.md`):**
  - Do **not** use MongoDB `TrafficLog` for live metrics because `receiveLiveFlow` randomly samples only ~15% of benign flows and overwrites `prediction` with the final label. Use the daily flow CSV exports exclusively.
  - Because `detection_method` distinguishes `"CNN"` vs `"Behavioral ... Detection"`, we can reconstruct **all three configurations** cleanly from every CSV row:
    1. **CNN only:** positive if `prediction` is not in `{"BENIGN", "NORMAL", "UNKNOWN", ""}` (report `UNKNOWN` / ML-error flow counts separately!).
    2. **Behavioural only:** positive if `detection_method` starts with `"Behavioral"` (label = `attack_type`).
    3. **Hybrid (final label):** positive if `attack_type` is not in `{"BENIGN", "NORMAL", "UNKNOWN", ""}` (i.e., `CNN OR Behavioural`, label = `attack_type`).

## Outputs
- `phase2/run_log.csv`
  - Exact header required by task:
    `run_id,attack,attacker_ip,target_ip,start_time,end_time,notes`
  - Empty data rows (user fills manually). Document timestamp format (`YYYY-MM-DDTHH:MM:SS`, matching `flow_cat.py` local time) and special `attack` value `NORMAL` (for normal-traffic sessions) in `phase2/README.md` / `phase2/user action.md`.
- `phase2/analyze_live.py`
- `phase2/results/live_metrics.csv`
- `phase2/results/live_summary.md`

## Implementation Steps
1. **Create `phase2/run_log.csv`** with exact columns:
   `run_id,attack,attacker_ip,target_ip,start_time,end_time,notes`
2. **CLI interface for `phase2/analyze_live.py` (`argparse`):**
   - `--flows` (one or more CSV paths or a directory, default `phase2/raw` or `ids/Outputs` — document both clearly).
   - `--run-log` (default `phase2/run_log.csv`).
   - `--output-dir` (default `phase2/results`).
   - `--grace-seconds` (default `5.0`, configurable — explains/handles the `FLOW_TIMEOUT (3.0s) + poll (1.0s)` lag between `end_time` of an attack and when its flow is written to CSV!). Explicitly record the grace window used in outputs and also allow `--grace-seconds 0` for strict windowing.
   - `--mode` (`attack`, `normal`, or `all`, default `all`).
   - `--overwrite` (guard against silently overwriting existing result files).
3. **Timestamp & label parsing:**
   - Parse `timestamp`, `start_time`, `end_time` strictly as ISO-8601 (`datetime.fromisoformat`, accepting space or `T` separator). Fail loudly with row number on malformed timestamps.
   - Validate `end_time > start_time` and non-empty `run_id`, `attack`.
4. **Ground-truth labeling (Attack mode):**
   - For each attack run (`attack.strip().upper() != "NORMAL"`):
     - A flow belongs to the run window if `start_time <= flow.timestamp <= end_time + grace_seconds`.
     - **Ground truth = positive (attack)** if `flow.src_ip == run.attacker_ip` (and optionally `flow.dst_ip == run.target_ip` when `target_ip` is provided — check exact match and report both counts if any flows from `attacker_ip` went to a different IP!).
     - All other flows inside the run window are **ground truth = negative (benign)**.
     - Deduplicate/flag overlapping run windows if two runs overlap in time so ground truth cannot be ambiguous.
   - **Per-run metrics (for each configuration: `cnn_only`, `behavioral_only`, `hybrid`):**
     - `detected` (`True`/`False`): at least 1 true-positive flow flagged as attack inside the run window.
     - `time_to_first_alert_sec`: `(first_tp_timestamp - run.start_time).total_seconds()` (note clearly in summary that flow CSV timestamps reflect flow *export* time, which includes `FLOW_TIMEOUT`).
     - TP, FP, FN, TN counts for flow-level precision and recall.
   - **Per-attack aggregate metrics (for each configuration):**
     - `runs`: total logged runs for that attack
     - `detected_runs`: count of runs with >= 1 TP alert
     - `mean_ttfa_sec`: mean time to first alert across **detected runs only** (report `N/A` if 0 detected; also report sample count `n_detected`)
     - `flow_precision` and `flow_recall`: micro-averaged across all runs of that attack (`TP / (TP + FP)` and `TP / (TP + FN)`, reporting `N/A` when denominator is 0)
     - Plus exact `tp`, `fp`, `fn`, `tn`, and `unknown_cnn_flows` (ML API errors) for full transparency.
   - **Bonus check (exact class match vs. binary detection):** Keep primary precision/recall as **attack vs. benign** detection, and optionally note in `live_summary.md` the predicted attack-label breakdown per run (useful to expose cross-detector overlap like `BruteForce` firing during `TCP Connection Flood`!).
5. **Normal-traffic session mode (`attack == "NORMAL"`):**
   - For each `NORMAL` session row (no attacker expected):
     - Duration in hours = `(end_time - start_time).total_seconds() / 3600.0`.
     - Select all flows inside `start_time <= flow.timestamp <= end_time` (ignore `attacker_ip` if blank; if specified, document filter).
     - For each configuration (`cnn_only`, `behavioral_only`, `hybrid`): count total flows, `false_alarms` (flows flagged as attack), `unknown_cnn_flows`, and `false_alarms_per_hour = false_alarms / duration_hours`.
     - Aggregate total duration (hours), total false alarms, and overall `false_alarms_per_hour` across all `NORMAL` sessions.
6. **Outputs:**
   - `phase2/results/live_metrics.csv` — tidy tabular rows (one row per `(mode, attack_or_session, config)` with all counts, detected runs, mean TTFA, precision, recall, or false alarms/hour).
   - `phase2/results/live_summary.md` — clean markdown tables ready for IEEE paper drafting, explicit notes on grace window / export-timestamp lag / `UNKNOWN` CNN errors / unlogged flows outside run windows / overlapping windows.

## Verification Plan
- Build a small synthetic unit-test fixture **only inside a temp directory or `phase2/scratch/`** (never in `phase2/results/` and never committed as real data!) to verify math for:
  - TP/FP/FN/TN, precision, recall, mean TTFA, `NORMAL` false alarms/hour.
  - Behavioral-only vs CNN-only vs hybrid separation (including `UNKNOWN` CNN rows and late behavioral override rows).
  - Overlapping run detection & malformed timestamp errors.
- Test running `analyze_live.py` on the empty `phase2/run_log.csv` template to verify it handles zero runs gracefully without inventing numbers.

## Open Items / Dependencies
- User fills in `phase2/run_log.csv` manually during live testing and copies/freezes raw flow CSVs into `phase2/raw/` (see `phase2/user action.md`).
- Confirm desired default `--grace-seconds` (recommend `5.0`s to account for `FLOW_TIMEOUT=3.0`s + `1.0`s polling sweep, and disclose exact value in the paper).
