# Phase 2 Engineering & Evaluation Log (AI-NIDS)

Chronological record of all Phase 2 configuration, code, tooling, and verification work—kept separately from Git commit history for use in the Phase 2 project report and IEEE paper documentation.

> **Integrity rule:** Only actual, verified changes and measured checks are recorded here. No estimated or fabricated evaluation numbers are included.

---

## Status Overview

| Item | Status | Key Artifact(s) |
|---|---|---|
| **Task 1** — Settings inventory & centralized config | Done (verified) | `phase2/config.json`, `phase2/SETTINGS.md` |
| **Task 2** — CICIDS2017 offline evaluation script | Script done & smoke-tested; **full 8-CSV run pending** | `phase2/eval_cicids.py` |
| **Audit Fixes A5–A10 + Hotspot `PC_IP` Refresh** | Done (unit-tested) | `ids/flow_cat.py`, `ids/capture_config.py`, `phase2/config.json` |
| **Audit Fixes B1–B2 + Clear MongoDB Data Button** | Done (unit/mock/TS-tested) | `ids/flow_cat.py`, `backend/src/controllers/settingController.js`, `backend/src/routes/settingRoutes.js`, `frontend/src/pages/Settings.tsx`, `frontend/src/pages/Settings.css` |
| **Audit Fixes C (Sync CNN & final labels + CSV import)** | Done (unit/mock-tested) | `ids/flow_cat.py`, `backend/src/models/TrafficLog.js`, `backend/src/controllers/detectionController.js`, `backend/src/controllers/trafficController.js` |
| **Task 3** — Live attack test tooling (`run_log.csv`, `analyze_live.py`) | Planned only | `phase2/task3 plan.md` |
| **Task 4** — Attack simulation private-network safety guard | Planned only | `phase2/task4 plan.md` |
| **`phase2/README.md`** — End-to-end step-by-step run guide | Pending (after Tasks 2–4) | — |

---

## Chronological Log

### 2026-12-27 — Task 1: Inventory & Centralized Configuration
- **Goal:** Locate every detector threshold, window size, flow timeout, endpoint timeout, confidence cutoff, fallback value, and sampling/retention setting; centralize them into one config file without changing existing defaults; document packet-counting logic and code discrepancies.
- **Files created:**
  - `phase2/config.json` — single source of truth for all runtime defaults.
  - `phase2/SETTINGS.md` — full settings inventory, plain-language explanation of all 6 behavioral detectors, and Section 3 discrepancy audit against the stated system description.
- **Existing files updated (wired to `phase2/config.json`):**
  - Python IDS: `ids/capture_config.py`, `ids/flow_cat.py`, `ids/feat.py`, `ids/app.py`.
  - Node backend: `backend/src/models/Setting.js`, `backend/src/controllers/settingController.js`, `backend/src/controllers/aiController.js`, `backend/src/controllers/detectionController.js`, `backend/src/controllers/trafficController.js`.
- **Verification:**
  - `ids\.venv\Scripts\python.exe -m py_compile` passed for all 4 Python files; import assertions confirmed every constant matched its original default value.
  - `node --check` passed for all 5 backend JS files; loading `Setting.js` confirmed defaults (`aiThreshold: 85`, `logRetention: 30`) match `phase2/config.json`.
- **Left intentionally untouched:** `frontend/src/pages/Settings.tsx` (Vite bundles inside `frontend/`, slider max `99` vs. backend schema max `100`) and `backend/src/config/db.js` (MongoDB driver connection timeouts).

### 2026-12-27 — Planning Docs & User Checklist
- **Goal:** Document actionable implementation plans for Tasks 2–4 and track user confirmations/manual actions so nothing is missed.
- **Files created:**
  - `phase2/task2 plan.md`
  - `phase2/task3 plan.md`
  - `phase2/task4 plan.md`
  - `phase2/user action.md`
- **Key findings discovered during planning:**
  - `ids/models/label_encoder_attacks.pkl` contains **14 attack classes**, including 3 `Web Attack` labels containing the Unicode replacement character (`\ufffd`).
  - `ids/models/scaler.pkl` (`StandardScaler`, `n_features_in_ = 78`) has **no** `feature_names_in_`, so `ids/app.py` slices the first 78 numeric columns **positionally**.
  - All 8 CICIDS2017 CSVs (`*.pcap_ISCX.csv`) are already present in `ids/data/` (~843 MB total).
  - Five prior daily capture CSVs exist in `ids/Outputs/` (`output-30-09-26.csv`, `output-04-10-26.csv`, `output-06-10-26.csv`, `output-07-10-26.csv`, `output-11-10-26.csv`).
  - All 6 attack scripts in `ids/attack/` hardcode `172.16.12.190` (`bruteforce_test.py` names it `PC_IP` instead of `TARGET_IP`); `icmp_flood_test.py` uses Windows `ping -n 30 -w 500` (~1 pkt/s, slower than `ICMP_FLOOD_THRESHOLD = 20 / 3.0s`).
- **User decisions recorded:**
  - Pretrained CNN weights, `scaler.pkl`, `label_encoder_attacks.pkl`, and `ids/app.py` were downloaded from an external **Hugging Face repository** whose training specs and train/test split indices are unknown.
  - Offline CICIDS2017 evaluation will be run via **terminal (`eval_cicids.py`)**, not through the web UI/MongoDB.
  - `Web Attack` encoding/dash variants will be normalized explicitly and logged (never silently dropped).
  - Because the PC connects via different mobile hotspots (changing local IP across sessions), Task 4 will always block public IPs and accept `--target <ip>` across RFC1918 private ranges + loopback (with optional allowlist lock in `config.json`).

### 2026-12-30 — Task 2: `phase2/eval_cicids.py` & `matplotlib` Verification
- **Goal:** Build and verify reproducible offline evaluation script using the exact saved scaler and two-stage 1D-CNN from `ids/app.py`.
- **Files created:** `phase2/eval_cicids.py`.
- **Key features:**
  - Mirrors `CNN1D_Binary`, `CNN1D_Attack`, and `preprocess()` verbatim from `ids/app.py`.
  - Streams CSVs in chunks (`--chunk-size 100000`) with batched PyTorch CPU inference (`--batch-size 1024`, measured fastest locally at ~803 rows/s vs. 128/512/4096).
  - Logs explicit `Web Attack` label normalization rules; keeps unmapped/missing labels in `cicids_predictions.csv` (`is_mapped=False`) and reports counts in `unmapped_label_counts`.
  - Verifies every CSV's 78 numeric columns match `ids/app.py` positionally.
  - Guards against accidentally overwriting raw results (requires `--overwrite`).
  - Includes `--plot-from-metrics <json>` for fast confusion-matrix PNG rendering from saved metrics JSON.
  - Added per-file atomic checkpointing (`--resume`, `--max-files N`, `--only-file <name>`) writing `<file>.part.csv` → `<file>.csv` + `<file>.done.json` so runs can be split across sittings safely and merged automatically once all CSVs complete (guards against mixing different `--limit-per-file` checkpoints).
- **Verification:**
  - Confirmed all 8 CSVs in `ids/data/` share identical 79-column UTF-8 schemas (`Destination Port` … `Idle Min`, `Label`) matching `ids/app.py` (`COLS_MATCH_APP_PY: True`).
  - Parity check vs. Flask `ids/app.py` `/predict`: **10/10 sampled rows matched** (0 label/confidence mismatches).
  - Label mapper unit test passed (`–`, `-`, `\x96` variants normalized; `ZeroDayMystery`, `None`, `""` flagged unmapped).
  - Overwrite guard verified (exits with code `2` when output exists).
  - Smoke test (`--limit-per-file 200`, **1,600 partial rows only**, saved to `phase2/scratch/smoke_eval/`, *not* paper results) completed in **2.54s**.
  - After user installed `matplotlib` in `ids\.venv` (automated pip had hit proxy `SSLCertVerificationError`; SSL was not bypassed), verified confusion-matrix PNG rendering visually on the smoke-test JSON — clean labels, zero overlaps, no broken glyph boxes.
- **Measured runtime estimate for full dataset:** ~803 rows/s on local CPU (2 PyTorch threads) → **~55–65 minutes** for all ~2.83M rows. **Full run has not yet been executed.**

### 2026-12-30 — Audit Fixes A5–A10 & Dynamic Hotspot `PC_IP` Refresh
- **Goal:** Fix behavioral detector logic bugs and label conflicts while **preserving** intentional performance optimizations (`packet_is_useful()` port pre-filtering, inbound-only `ip.dst == PC_IP` filter, and fixed-window alert cooldowns).
- **Files modified:** `ids/flow_cat.py`, `ids/capture_config.py`, `phase2/config.json`, `phase2/SETTINGS.md`.
- **Changes made:**
  - **A5 (double-counting):** `detect_http_dos()` now counts only HTTP request payloads (`GET `, `POST `, `HEAD ` — no bare SYNs); `detect_bruteforce()` counts only login payloads on `HTTP_PORTS` and only pure SYNs on non-HTTP `AUTH_SERVICE_PORTS`.
  - **A6 (BruteForce keyword tightening):** Restricted payload keyword checks to `HTTP_PORTS` (`80, 443, 8080, 5000, 3000, 8000`) and switched `"auth"` to word-boundary regex `\bauth\b` (ignores `"author"`/`"authority"`).
  - **A7 (fallback ports removed):** Removed unused `fallback_http_ports` / `HTTP_DOS_FALLBACK_PORTS` from `config.json`, `capture_config.py`, `flow_cat.py`, and `SETTINGS.md` (all 5 former fallback ports `80, 443, 8080, 5000, 3000` are already in `http_ports`).
  - **A8 (`/login` separation):** Added `_is_login_http_request()` so `detect_http_dos()` skips `/login` (and `/login/...`) paths handled by `detect_bruteforce()`.
  - **A9 (consistent precedence):** Added `BEHAVIORAL_PRIORITY = ("TCP Connection Flood", "PortScan", "HTTP DoS", "BruteForce", "UDP Flood", "ICMP Flood")` and `_should_replace_label()`; applied identically in `mark_active_flows_as_attack()` and `get_active_behavioral_attack()`.
  - **A10 (scoped flow tagging):** Keyed `http_dos_tracker`/`active_http_dos`, `udp_flood_tracker`/`active_udp_floods`, and `icmp_flood_tracker`/`active_icmp_floods` by `(source_ip, target_ip)`; scoped both flow marking and active lookup to `(src_ip, dst_ip, protocol, dst_port)`.
  - **Hotspot `PC_IP` refresh:** Added `refresh_pc_ip()` inside `cleanup_behavioral_trackers()` (runs every `1.0`s off the packet hot path), ignoring transient `127.x.x.x` fallbacks. *(If switching between two different network adapters, restart `flow_cat.py` so Scapy rebinds `AsyncSniffer`.)*
- **Verification:** `py_compile` + comprehensive Scapy unit test suite passed all assertions:
  - A5 single-count thresholds (`7` logins → no alert, `8th` → `BruteForce`; `24` GETs → no alert, `25th` → `HTTP DoS`).
  - A6 port restriction & `\bauth\b` boundary matching.
  - A7 no hidden fallback when `8080` is removed from `HTTP_PORTS`.
  - All 6 simulation patterns with realistic delays: `tcp_flood_test.py` → `TCP Connection Flood`; `bruteforce_test.py` → `BruteForce`; `http_dos_test.py` (with keep-alive) → `HTTP DoS`; `portscan_test.py` → `PortScan`; `udp_flood_test.py` → `UDP Flood`; `icmp_flood_test.py` (0.1s Linux rate) → `ICMP Flood`.
  - A9 SSH port `22` SYN flood upgrades `BruteForce` → `TCP Connection Flood` without downgrade.
  - A10 strict `(src_ip, dst_ip, protocol, dst_port)` isolation.
  - Dynamic `PC_IP` refresh (`192.168.43.31` → `172.16.12.190`), transient loopback ignored, preserved ignored-port filtering (`53`, `5001`), and fixed-window cooldown.
- **Note for report / Task 4:** `ids/attack/http_dos_test.py` calls `requests.get(URL)` without `requests.Session()` (opening 40 fresh TCP sockets in ~2.0s), which genuinely exceeds `TCP_SYN_FLOOD_THRESHOLD = 30 / 3.0s` and therefore triggers both `HTTP DoS` and `TCP Connection Flood` (final label upgraded to `TCP Connection Flood`).

### 2026-12-31 — Audit Fixes B1, B2 & Clear MongoDB Data Button
- **Goal:** Sync final labels across CSV/Socket.IO/MongoDB (B1), eliminate duplicate backend flow POSTs (B2), leave B3–B5 unchanged, and add a UI button to reset MongoDB telemetry data between test runs.
- **Files modified:** `ids/flow_cat.py`, `backend/src/controllers/settingController.js`, `backend/src/routes/settingRoutes.js`, `frontend/src/pages/Settings.tsx`, `frontend/src/pages/Settings.css`, `phase2/SETTINGS.md`.
- **Changes made:**
  - **B1:** `create_live_payload()` now reads `attack_type`, `is_attack`, `confidence`, and `detection_method` from `final_detection` (including late `get_active_behavioral_attack()` overrides).
  - **B2:** Removed the duplicate `send_live_monitor(live_payload)` call inside `process_flow()`; `send_flow_to_backend()` now sends **one** POST per completed flow to `/api/detections/live-flow` (which both emits Socket.IO and persists to MongoDB). Corrected `send_live_monitor()`'s docstring.
  - **Clear MongoDB Data button:** Added JWT-protected `DELETE /api/settings/clear-database` (deletes `TrafficLog`, `Alert`, and `Prediction`; preserves `User`, `Setting`, and `ids/Outputs/*.csv`; emits Socket.IO `dashboard-update`) and a Danger Zone card with confirmation dialog in `Settings.tsx`.
- **Verification:**
  - `py_compile` + Python unit test passed for B1 (late `PortScan` override over CNN `BENIGN`) and B2 (exactly `1` POST to `BACKEND_FLOW_URL` per flow).
  - `node --check` passed on both backend files; mocked `clearDatabase()` returned HTTP `200` with exact counts.
  - `npx tsc --noEmit` in `frontend/` passed with zero errors.
  - *(Live MongoDB wipe was not executed.)*

### 2026-12-31 — Audit Fixes C: Preserve Both CNN Prediction & Final Label + CSV Sync Fix
- **Goal:** Keep both the raw CNN prediction and the final post-override attack type in Socket.IO and MongoDB (while preserving the compact summary payload and ~15% benign sampling for MongoDB's 512 MB free tier), and fix `syncCsvToMongo()` reading columns in the wrong order.
- **Design decision:** Kept `prediction`, `label`, and `attack_type` as the **final post-override decision** (so all existing dashboard/traffic/reports/incident queries and React UI filters stay intact) and added two optional lightweight string fields: `cnn_prediction` and `detection_method`.
- **Files modified:** `ids/flow_cat.py`, `backend/src/models/TrafficLog.js`, `backend/src/controllers/detectionController.js`, `backend/src/controllers/trafficController.js`, `phase2/SETTINGS.md`.
- **Changes made:**
  - `create_live_payload()` adds `"cnn_prediction"` (raw CNN `attack_type`, or `"UNKNOWN"` on error).
  - `TrafficLog` schema adds optional `cnn_prediction` and `detection_method` (`default: null`).
  - `receiveLiveFlow` emits and saves `cnn_prediction` and `detection_method` (retaining `BENIGN_SAMPLING_PROBABILITY = 0.15`). `receiveAttack` and `receivePortScan` save `cnn_prediction: null` and `detection_method`.
  - `syncCsvToMongo()` now reads `attack_type` before `prediction` for the final label, and saves raw `cols["prediction"]` into `cnn_prediction` plus `cols["detection_method"]` into `detection_method`.
- **Verification:**
  - `py_compile` + Python unit test passed (`create_live_payload` keeps `prediction="PortScan"`, `cnn_prediction="BENIGN"` on late override; `cnn_prediction="UNKNOWN"` on ML error).
  - `node --check` passed on all 3 backend files.
  - Mocked Node tests passed for `TrafficLog` schema fields, `receiveLiveFlow`, and `syncCsvToMongo()` (temporary CSV deleted after test).

---

## Report Notes & Methodological Disclosures

- **External ML provenance:** Pretrained weights (`cnn1d_binary.pth`, `cnn1d_attacks_only.pth`), `scaler.pkl`, `label_encoder_attacks.pkl`, and `ids/app.py` come from an external Hugging Face repository without published train/test split indices. Offline CICIDS2017 metrics should be reported as evaluation on the full provided CSVs, not as a verified unseen test split.
- **Ground-truth source for live evaluation (Task 3):** Always use daily flow CSV exports in `ids/Outputs/` (frozen as read-only copies in `phase2/raw/`), **not** MongoDB (MongoDB downsamples ~85% of benign flows and historically stored duplicate/mismatched records prior to the B1/B2/C fixes).
- **Pre-existing audit items intentionally kept:** `packet_is_useful()` port pre-filtering, inbound-only `ip.dst == PC_IP` filter, fixed-window alert cooldowns, `B3` (direct behavioral alerts bypassing CNN), `B4` (Stage 1 `argmax` with unenforced UI `aiThreshold`), `B5` (`UNKNOWN` on ML timeout/error), `2.0`s ML API timeout, and all four Section D items (~15% benign MongoDB downsampling for the 512 MB free tier, severity mismatch on CSV re-import, zero-confidence coercion `0 || 0.95`, and cosmetic `aiThreshold` slider range `50–99` vs. `50–100`).

---

## Next / Pending Work
- Run full CICIDS2017 offline evaluation (`phase2/eval_cicids.py --data-path ids\data --output-dir phase2\results`) and append final summary metadata/timestamps here.
- Build Task 3 (`phase2/run_log.csv` and `phase2/analyze_live.py`).
- Build Task 4 (`ids/attack/target_guard.py` + CLI `--target` across all 6 attack scripts).
- Collect live runs for all 6 attacks + normal-traffic baseline, freeze raw CSVs in `phase2/raw/`, and run `analyze_live.py`.
- Write `phase2/README.md` with exact step-by-step reproducibility instructions.
