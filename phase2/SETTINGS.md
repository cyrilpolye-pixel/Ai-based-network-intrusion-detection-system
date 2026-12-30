# AI-NIDS Settings Inventory & Behavioral Detector Reference

All detector thresholds, sliding-window sizes, flow timeouts, endpoint timeouts, confidence cutoffs, fallback values, and sampling/retention defaults have been centralized into [`phase2/config.json`](./config.json) **without changing any existing default values or detection behavior**.

---

## 1. Centralized Configuration Inventory (`phase2/config.json`)

### 1.1 Capture, Flow & Feature Extraction Settings

| Config Key (`phase2/config.json`) | Default Value | Original Source | Current Consumer(s) | Purpose |
|---|---|---|---|---|
| `capture.portscan_test_mode` | `true` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | `true` skips port filtering in `packet_is_useful()` (all non-ignored TCP/UDP/ICMP packets pass). `false` restricts TCP/UDP to `monitored_ports ∪ auth_service_ports ∪ http_ports`. |
| `capture.ignored_ports` | `[53, 5001]` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | TCP/UDP ports excluded from flow tracking and behavioral detection (DNS and local Flask ML service). |
| `capture.monitored_ports` | `[]` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Extra ports monitored when `portscan_test_mode` is `false`. |
| `capture.flow_timeout_seconds` | `3.0` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Inactivity timeout before a flow is finalized, feature-extracted, sent to the CNN, and exported. |
| `capture.flow_expiration_poll_interval_seconds` | `1.0` | `ids/flow_cat.py` (`flow_expiration_worker`) | `ids/capture_config.py`, `ids/flow_cat.py` | Sleep interval between flow-timeout sweeps. Actual expiration occurs between `3.0`s and `~4.0`s of inactivity. |
| `capture.behavioral_cleanup_interval_seconds` | `1.0` | `ids/flow_cat.py` (`cleanup_behavioral_trackers`) | `ids/capture_config.py`, `ids/flow_cat.py` | Sleep interval between cleanup sweeps of expired detector tracker entries and `active_*` flags. |
| `capture.output_file` | `"flow_output.txt"` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Verbose human-readable capture/detection log file (written relative to working directory). |
| `capture.output_dir` | `"Outputs"` | `ids/flow_cat.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Directory for daily flow CSV exports (`output-DD-MM-YY.csv`). |
| `capture.active_idle_threshold_seconds` | `1.0` | `ids/feat.py` (`calculate_active_idle` and inline loop in `calculate_features`) | `ids/feat.py` | Inter-arrival time boundary: gaps `<= 1.0`s accumulate into Active periods; gaps `> 1.0`s become Idle periods. |

### 1.2 Service Endpoints & HTTP Timeouts

| Config Key (`phase2/config.json`) | Default Value | Original Source | Current Consumer(s) | Purpose |
|---|---|---|---|---|
| `endpoints.ml_api_url` | `"http://127.0.0.1:5001/predict"` | `ids/capture_config.py`, `backend/src/controllers/aiController.js` | `ids/capture_config.py`, `ids/flow_cat.py`, `backend/src/controllers/aiController.js` | Flask two-stage CNN prediction endpoint. |
| `endpoints.ml_api_host` | `"127.0.0.1"` | `ids/app.py` | `ids/app.py` | Bind host for Flask ML service. |
| `endpoints.ml_api_port` | `5001` | `ids/app.py` | `ids/app.py` | Bind port for Flask ML service. |
| `endpoints.ml_api_timeout_seconds` | `2.0` | `ids/flow_cat.py` (`send_to_ml`) | `ids/capture_config.py`, `ids/flow_cat.py` | HTTP request timeout for live flow calls to Flask `/predict`. |
| `endpoints.backend_attack_url` | `"http://127.0.0.1:5000/api/detections/attack"` | `ids/flow_cat.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Node backend endpoint for direct behavioral alerts (detectors 2–6). |
| `endpoints.backend_portscan_url` | `"http://127.0.0.1:5000/api/detections/portscan"` | `ids/flow_cat.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Node backend endpoint for direct PortScan alerts (detector 1). |
| `endpoints.backend_flow_url` | `"http://127.0.0.1:5000/api/detections/live-flow"` | `ids/flow_cat.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Node backend endpoint for completed flows (called twice per flow — see Section 3). |
| `endpoints.backend_timeout_seconds` | `2.0` | `ids/flow_cat.py` (`send_*_to_backend`, `send_live_monitor`) | `ids/capture_config.py`, `ids/flow_cat.py` | HTTP timeout for all backend POST requests from `flow_cat.py`. |

### 1.3 Behavioral Detector Settings

| Config Key (`phase2/config.json`) | Default Value | Original Source | Current Consumer(s) | Purpose |
|---|---|---|---|---|
| `detectors.portscan.port_threshold` | `10` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Distinct destination ports required to flag a PortScan. |
| `detectors.portscan.window_seconds` | `5.0` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Sliding window for distinct destination ports and `active_portscans` duration. |
| `detectors.bruteforce.threshold` | `8` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Matching packet count required to flag BruteForce. |
| `detectors.bruteforce.window_seconds` | `10.0` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Sliding window for BruteForce attempts and `active_bruteforce` duration. |
| `detectors.bruteforce.auth_service_ports` | `[8080, 80, 443, 21, 22, 23, 3389, 25, 110, 143]` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Destination ports whose pure TCP SYN packets count as BruteForce attempts (also included in `allowed_ports` when `portscan_test_mode` is `false`). |
| `detectors.bruteforce.login_payload_keywords` | `["post ", "/login", "password", "auth"]` | `ids/flow_cat.py` (`detect_bruteforce`) | `ids/capture_config.py`, `ids/flow_cat.py` | Case-insensitive payload keywords checked **only** on `http_ports` (`"auth"` uses word-boundary regex `\bauth\b` so `"author"` does not match). |
| `detectors.http_dos.threshold` | `25` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Matching HTTP request payload count required to flag HTTP DoS. |
| `detectors.http_dos.window_seconds` | `5.0` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Sliding window for HTTP DoS count and `active_http_dos` duration. |
| `detectors.http_dos.http_ports` | `[80, 443, 8080, 5000, 3000, 8000]` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Only destination ports inspected by HTTP DoS detector (hardcoded `fallback_http_ports` removed; all 5 former fallback ports are included here). |
| `detectors.http_dos.http_methods` | `["GET ", "POST ", "HEAD "]` | `ids/flow_cat.py` (`detect_http_dos`) | `ids/capture_config.py`, `ids/flow_cat.py` | Case-sensitive TCP payload prefixes counted as HTTP requests. |
| `detectors.tcp_syn_flood.threshold` | `30` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Pure TCP SYN count required to flag TCP Connection Flood. |
| `detectors.tcp_syn_flood.window_seconds` | `3.0` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Sliding window for SYN count and `active_tcp_floods` duration. |
| `detectors.udp_flood.threshold` | `35` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | UDP datagram count required to flag UDP Flood. |
| `detectors.udp_flood.window_seconds` | `3.0` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Sliding window for UDP count and `active_udp_floods` duration. |
| `detectors.icmp_flood.threshold` | `20` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | ICMP Echo Request count required to flag ICMP Flood. |
| `detectors.icmp_flood.window_seconds` | `3.0` | `ids/capture_config.py` | `ids/capture_config.py`, `ids/flow_cat.py` | Sliding window for ICMP Echo Request count and `active_icmp_floods` duration. |
| `detectors.icmp_flood.icmp_echo_request_type` | `8` | `ids/flow_cat.py` (`detect_icmp_flood`) | `ids/capture_config.py`, `ids/flow_cat.py` | ICMP type code counted as ping flood packets (`8` = Echo Request). |

### 1.4 ML Inference, Confidence Cutoffs, Fallbacks, Sampling & Retention

| Config Key (`phase2/config.json`) | Default Value | Original Source | Current Consumer(s) | Purpose |
|---|---|---|---|---|
| `ml_and_confidence.binary_decision_mode` | `"argmax"` | `ids/app.py` | Documentary only (`ids/app.py` uses `torch.argmax`) | Stage 1 binary CNN picks the higher-probability class (`0` = `BENIGN`, `1` = `ATTACK`); equivalent to a 0.50 decision boundary on softmax output. |
| `ml_and_confidence.binary_confidence_cutoff` | `null` | `ids/app.py` | Documentary only | Confirms no extra confidence threshold gates CNN attack predictions. |
| `ml_and_confidence.confidence_round_decimals` | `4` | `ids/app.py` | `ids/app.py` | Decimal places used when rounding `confidence` and `binary_confidence` in `/predict` JSON responses. |
| `ml_and_confidence.behavioral_confidence` | `1.0` | `ids/flow_cat.py`, `backend/src/controllers/detectionController.js` | `ids/capture_config.py`, `ids/flow_cat.py`, `backend/src/controllers/detectionController.js` | Fixed confidence assigned to behavioral detections (`1.0` / 100%). |
| `ml_and_confidence.ai_threshold_percent_ui` | `85` | `backend/src/models/Setting.js`, `backend/src/controllers/settingController.js`, `frontend/src/pages/Settings.tsx` | `backend/src/models/Setting.js`, `backend/src/controllers/settingController.js` | Stored UI/DB setting (`aiThreshold`). **Not enforced** by `app.py`, `flow_cat.py`, `aiController.js`, or `detectionController.js`. |
| `ml_and_confidence.ai_threshold_min_percent` | `50` | `backend/src/models/Setting.js`, `frontend/src/pages/Settings.tsx` | `backend/src/models/Setting.js` | Minimum allowed value for `aiThreshold`. |
| `ml_and_confidence.ai_threshold_max_percent_backend` | `100` | `backend/src/models/Setting.js` | `backend/src/models/Setting.js` | Maximum allowed value for `aiThreshold` in MongoDB schema. |
| `ml_and_confidence.ai_threshold_max_percent_frontend` | `99` | `frontend/src/pages/Settings.tsx` | Documentary only (browser bundle does not import outside Vite root) | Slider `max` attribute in React Settings page. |
| `ml_and_confidence.severity_confidence_cutoffs.critical` | `0.95` | `backend/src/controllers/aiController.js` | `backend/src/controllers/aiController.js` | CNN attack alerts via `/api/ai/predict` with `confidence >= 0.95` get `Critical` severity. |
| `ml_and_confidence.severity_confidence_cutoffs.high` | `0.85` | `backend/src/controllers/aiController.js` | `backend/src/controllers/aiController.js` | `0.85 <= confidence < 0.95` gets `High` severity. |
| `ml_and_confidence.severity_confidence_cutoffs.medium` | `0.70` | `backend/src/controllers/aiController.js` | `backend/src/controllers/aiController.js` | `0.70 <= confidence < 0.85` gets `Medium` severity (`< 0.70` gets `Low`). |
| `ml_and_confidence.fallback_confidence_attack` | `0.95` | `backend/src/controllers/detectionController.js` (`receiveFlow`, `receiveLiveFlow`) | `backend/src/controllers/detectionController.js` | Fallback confidence written if an incoming attack flow omits or sends falsy `confidence` (`0`). |
| `ml_and_confidence.fallback_confidence_benign` | `0.99` | `backend/src/controllers/detectionController.js` (`receiveFlow`, `receiveLiveFlow`) | `backend/src/controllers/detectionController.js` | Fallback confidence written if an incoming benign flow omits or sends falsy `confidence` (`0`). |
| `ml_and_confidence.fallback_confidence_csv_sync` | `0.95` | `backend/src/controllers/trafficController.js` (`syncCsvToMongo`) | `backend/src/controllers/trafficController.js` | Fallback confidence when importing a CSV row whose `confidence` cell is missing or `0`. |
| `ml_and_confidence.benign_mongo_sampling_probability` | `0.15` | `backend/src/controllers/detectionController.js` (`receiveLiveFlow`) | `backend/src/controllers/detectionController.js` | Benign live flows are persisted to MongoDB randomly with ~15% probability (`Math.random() < 0.15`); attacks are saved 100%. |
| `ml_and_confidence.log_retention_days` | `30` | `backend/src/models/Setting.js`, `backend/src/controllers/settingController.js`, `frontend/src/pages/Settings.tsx` | `backend/src/models/Setting.js`, `backend/src/controllers/settingController.js` | Default retention value stored in DB/UI (no automatic pruning job was found in `backend/src/`). |
| `ml_and_confidence.log_retention_min_days` | `1` | `backend/src/models/Setting.js`, `frontend/src/pages/Settings.tsx` | `backend/src/models/Setting.js` | Minimum allowed `logRetention`. |
| `ml_and_confidence.log_retention_max_days` | `365` | `backend/src/models/Setting.js`, `frontend/src/pages/Settings.tsx` | `backend/src/models/Setting.js` | Maximum allowed `logRetention`. |

### 1.5 Non-Detector Settings Left In Place (For Completeness)

- `backend/src/config/db.js`: MongoDB driver timeouts (`serverSelectionTimeoutMS: 15000`, `socketTimeoutMS: 45000`, `connectTimeoutMS: 15000`).
- `ids/flow_cat.py`: Main-loop wait `stop_event.wait(0.3)` and shutdown `sniffer.join(timeout=0.5)`.
- `frontend/src/pages/Settings.tsx`: Local browser fallback `DEFAULT_SETTINGS.aiThreshold = 85`, slider `min={50}` / `max={99}`, `logRetention = 30` (not wired to `phase2/config.json` because Vite bundles only inside `frontend/`).
- `frontend/src/pages/Incident.tsx`: Display fallback `formatConfidence(traffic?.confidence || 0.95)`.
- `ids/app.py`: Model artifacts (`models/cnn1d_binary.pth`, `models/cnn1d_attacks_only.pth`, `models/scaler.pkl`, `models/label_encoder_attacks.pkl`).
- `ids/flow_cat.py`: Local host IP (`PC_IP`) is auto-detected at startup by `get_local_ip()` in `ids/capture_config.py`.

---

## 2. How Each of the Six Behavioral Detectors Counts Packets

All six detectors live in `ids/flow_cat.py` and only run on packets that **first pass `packet_is_useful(packet)`**. Inside every detector, packets are further restricted to **inbound traffic targeting `PC_IP` from a different IP** (`ip.dst == PC_IP` and `ip.src != PC_IP`).

1. **PortScan (`detect_portscan`)**
   - Counts **inbound TCP pure-SYN packets** (`SYN=1`, `ACK=0`) whose destination port is not in `ignored_ports` (`{53, 5001}`).
   - Groups counts by `(source_ip, target_ip)` in a dictionary mapping each destination port to the **most recent timestamp** a SYN hit that port.
   - On each packet, ports older than `5.0`s (`now - ts > 5.0`) are evicted; repeated SYNs to the same port refresh its timestamp without raising the count.
   - Fires when **at least `10` distinct destination ports** remain inside the `5.0`s window.

2. **BruteForce (`detect_bruteforce`)** *(updated for A5/A6)*
   - Counts **inbound TCP packets** using mutually exclusive rules so fresh connections are counted **once**:
     - On **`http_ports`** (`80, 443, 8080, 5000, 3000, 8000`): counts **only** TCP `Raw` payloads (lowercased) matching `login_payload_keywords` (`"post "`, `"/login"`, `"password"`, or word-boundary `\bauth\b` so `"author"`/`"authority"` do not match). Bare SYNs are ignored on HTTP ports.
     - On **non-HTTP `auth_service_ports`** (`21, 22, 23, 25, 110, 143, 3389`): counts **only** pure TCP SYNs (`SYN=1`, `ACK=0`).
   - Payloads on ports outside `auth_service_ports ∪ http_ports` are no longer scanned.
   - Groups timestamps in a list keyed by `(source_ip, dport)` and keeps timestamps where `now - t <= 10.0`s.
   - Fires when **at least `8` matching packets** are in the list.

3. **HTTP DoS (`detect_http_dos`)** *(updated for A5/A7/A8)*
   - Counts **inbound TCP packets** targeting **`http_ports`** (`80, 443, 8080, 5000, 3000, 8000`) whose TCP `Raw` payload starts with `"GET "`, `"POST "`, or `"HEAD "` (case-sensitive) **and** whose request path is **not** `/login` (or `/login/...`, handled by `detect_bruteforce()`).
   - Bare SYNs are no longer counted (fixing double-counting and SYN-flood overlap). Encrypted HTTPS (port 443) payloads are unreadable, so HTTPS-only floods do not trigger HTTP DoS by payload; SYN floods on 443 still trigger `TCP Connection Flood`.
   - Groups timestamps in a list keyed by **`(source_ip, target_ip)`** and keeps timestamps where `now - t <= 5.0`s.
   - Fires when **at least `25` matching request packets** are in the list.

4. **TCP Connection Flood (`detect_tcp_flood`)**
   - Counts **inbound TCP pure-SYN packets** (`SYN=1`, `ACK=0`).
   - Groups timestamps in a list keyed by `(source_ip, dport)` and keeps timestamps where `now - t <= 3.0`s.
   - Fires when **at least `30` SYN packets** hit the same destination port from the same source within `3.0`s.

5. **UDP Flood (`detect_udp_flood`)**
   - Counts **all inbound UDP packets** that passed `packet_is_useful()`. (Ports `53` and `5001` are already dropped by `packet_is_useful()`.)
   - Groups timestamps in a list keyed by **`source_ip` only** (across all UDP destination ports) and keeps timestamps where `now - t <= 3.0`s.
   - Fires when **at least `35` UDP packets** arrive within `3.0`s.

6. **ICMP Flood (`detect_icmp_flood`)**
   - Counts **inbound ICMP Echo Request packets** (`icmp.type == 8` only; replies and other ICMP types are ignored).
   - Groups timestamps in a list keyed by **`source_ip` only** and keeps timestamps where `now - t <= 3.0`s.
   - Fires when **at least `20` Echo Requests** arrive within `3.0`s.

---

## 3. Code Discrepancies vs. Stated Description

Stated description:
> *"six sliding-window detectors; behavioural detection overrides the CNN label; the exported record keeps both the CNN prediction and the final attack type."*

### A. Discrepancies in "six sliding-window detectors"

1. **Pre-filtering silently hides traffic from detectors when `portscan_test_mode = false`.**

   `packet_is_useful()` in `ids/flow_cat.py` runs *before* all six detectors. When `portscan_test_mode` is `false`, TCP/UDP packets whose `sport` and `dport` are outside `monitored_ports ∪ auth_service_ports ∪ http_ports` are dropped before reaching `detect_portscan`, `detect_tcp_flood`, `detect_udp_flood`, or payload-based `detect_bruteforce`. Only ICMP always bypasses this port filter.
2. **Inbound-only direction filter.**
   All six detectors drop packets where `ip.dst != PC_IP` or `ip.src == PC_IP`. Outbound attacks, loopback/self-scans (`src == dst == PC_IP`), and routed traffic not addressed to `PC_IP` are never counted.
3. **Alert cooldown is fixed from first detection, not sliding, and PortScan lacks an inline expiry check.**
   - For detectors 2–6, once triggered, `active_*[key]["detected_at"]` is fixed at the first trigger time and suppresses repeat alerts until `now - detected_at > window_seconds`.
   - `detect_portscan()` does **not** check expiry inline on `active_portscans`; it relies on `cleanup_behavioral_trackers()`, which sleeps `1.0`s between sweeps, so PortScan alert suppression lasts roughly `5.0–6.0`s instead of strictly `5.0`s.
4. **PortScan only counts TCP SYN scans.**
   FIN, NULL, XMAS, ACK, and UDP port scans are not counted.
5. **Fixed — Double-counting in BruteForce and HTTP DoS.**
   `detect_http_dos()` now counts only matching HTTP request payloads (no bare SYNs). `detect_bruteforce()` counts only login payloads on `http_ports` and only pure SYNs on non-HTTP `auth_service_ports`.
6. **Fixed — BruteForce payload keywords on all ports and substring false positives.**
   Payload keyword inspection is now restricted to `http_ports` (covering `80, 443, 8080, 5000, 3000, 8000`), and `"auth"` uses a word-boundary regex (`\bauth\b`) so `"author"`/`"authority"` do not match.
7. **Fixed — Hardcoded HTTP fallback ports removed.**
   `fallback_http_ports` was removed from `phase2/config.json`, `ids/capture_config.py`, and `ids/flow_cat.py`; `detect_http_dos()` now uses `http_ports` exclusively (which already contains `80, 443, 8080, 5000, 3000, 8000`). `PUT`/`DELETE`/`OPTIONS`, Slowloris partial headers, and encrypted HTTPS payloads remain outside this detector's scope.
8. **Fixed — Cross-detector overlap on TCP SYN floods and `/login` bursts.**
   Removing SYNs from `detect_http_dos()` and HTTP-port `detect_bruteforce()` ensures a single-port SYN flood triggers only `TCP Connection Flood` (and on non-HTTP auth ports, `TCP Connection Flood` outranks `BruteForce` via `BEHAVIORAL_PRIORITY`). Skipping `/login` paths in `detect_http_dos()` ensures `bruteforce_test.py` triggers only `BruteForce`.
9. **Fixed — Consistent detector precedence (`BEHAVIORAL_PRIORITY`).**
   `mark_active_flows_as_attack()`, `handle_packet()`, and `get_active_behavioral_attack()` now share one priority order: `TCP Connection Flood > PortScan > HTTP DoS > BruteForce > UDP Flood > ICMP Flood`. Lower-priority alerts no longer overwrite higher-priority labels.
10. **Fixed — Flow tagging scoped by `(src_ip, dst_ip, protocol, dst_port)`.**
    `active_http_dos`, `active_udp_floods`, and `active_icmp_floods` (and their trackers) are now keyed by `(source_ip, target_ip)`. Both `mark_active_flows_as_attack()` and `get_active_behavioral_attack()` check matching `src_ip`, `dst_ip`, `protocol`, and (for `BruteForce`, `TCP Connection Flood`, and `HTTP DoS`) `dst_port`.
11. **Added — Dynamic `PC_IP` refresh for hotspot switching.**
    `refresh_pc_ip()` runs inside `cleanup_behavioral_trackers()` (every `1.0`s, off the packet hot path) and updates `PC_IP` if the active LAN/hotspot IP changes (ignoring transient `127.x.x.x` fallbacks). *Caveat: if switching to a **different network adapter** (e.g., Wi-Fi to Ethernet), restart `flow_cat.py` so Scapy rebinds `AsyncSniffer` to the new interface.*

### B. Discrepancies in "behavioural detection overrides the CNN label"

1. **`create_live_payload()` and `send_flow_to_backend()` miss late behavioral overrides.**
   In `process_flow()`, `final_detection` checks `flow.get("behavioral_detection")` **and falls back** to `get_active_behavioral_attack(flow["src_ip"], flow.get("dst_port"))`. However, `create_live_payload()` and `send_flow_to_backend()` check **only** `flow.get("behavioral_detection")`. If an attack became active *after* the flow's last packet arrived (before flow expiration), the CSV records the behavioral attack, while the live feed and MongoDB receive the CNN label paired with `detection_method: "Behavioral ... Detection"`.
2. **Duplicate POST to `/api/detections/live-flow` per flow.**
   `process_flow()` calls both `send_live_monitor(live_payload)` and `send_flow_to_backend(...)`, and both POST to `BACKEND_FLOW_URL` (`http://127.0.0.1:5000/api/detections/live-flow`). Contrary to `send_live_monitor()`'s docstring (*"does not store the live stream in MongoDB"*), `receiveLiveFlow` saves 100% of attacks (and ~15% of benign flows) to MongoDB, so every attack flow is persisted and alerted **twice** via this path.
3. **Direct behavioral alerts bypass the CNN completely.**
   `send_portscan_to_backend()` and `send_attack_to_backend()` fire immediately from `handle_packet()` without waiting for flow expiration or querying the CNN.
4. **No CNN confidence cutoff is enforced.**
   `ids/app.py` uses `torch.argmax()` on softmax outputs; `aiThreshold` (`85%`) in MongoDB/React Settings is never read by Python or Node detection paths.
5. **Silent ML API errors.**
   If Flask `/predict` fails or times out (`2.0`s), `send_to_ml()` returns `{"error": ...}`. Without a behavioral override, `write_flow_to_csv()` records `prediction="UNKNOWN"`, `attack_type="UNKNOWN"`, `confidence=0`, `detection_method="CNN"`. (Examples of `UNKNOWN` rows exist in `ids/Outputs/output-11-10-26.csv`.)

### C. Discrepancies in "the exported record keeps both the CNN prediction and the final attack type"

| Export / Record Destination | Keeps Both CNN Prediction and Final Attack Type? | Actual Behavior / Caveat |
|---|---|---|
| Daily CSV (`ids/Outputs/output-DD-MM-YY.csv`) | **Yes** (`prediction` = CNN, `attack_type` = final) | `confidence` saves **only the CNN confidence** (not `1.0` when overridden by behavioral detection). Stage 1 `binary_confidence` is discarded. ML errors appear as `UNKNOWN`. |
| Text log (`ids/flow_output.txt`) | **Yes** | Prints separate `BEHAVIORAL DETECTION`, `CNN ML PREDICTION`, and `FINAL NIDS DETECTION` sections (with raw CNN dict nested inside `final_detection["cnn_prediction"]` when overridden). |
| Socket.IO `live-traffic` payload (`create_live_payload()`) | **No** | Sets `label`, `prediction`, and `attack_type` all to the **same** post-override label. The raw CNN prediction is overwritten and lost. |
| MongoDB `TrafficLog` via `send_flow_to_backend()` -> `receiveLiveFlow` | **No** | `label` and `prediction` are both set to the **same** post-override label. The `TrafficLog` Mongoose schema has no `cnn_prediction` or `detection_method` fields. |
| MongoDB `TrafficLog` via `syncCsvToMongo()` (`backend/src/controllers/trafficController.js`) | **No** (inverted!) | Reads `cols["prediction"]` first (`prediction \|\| attack_type \|\| label`), which is the **CNN column** in the daily CSV — so behavioral overrides in `attack_type` are **ignored** on CSV import, and `detection_method` is dropped. |
| Direct behavioral alerts (`receiveAttack`, `receivePortScan`) | **No** | No CNN prediction exists; `label` and `prediction` are both set to the behavioral `attack_type`. |

### D. Other Evaluation-Relevant Inconsistencies Found

- **`aiThreshold` range mismatch:** `backend/src/models/Setting.js` allows `50–100`, while `frontend/src/pages/Settings.tsx` slider restricts `50–99` (and the setting is never applied to inference).
- **Severity mapping mismatch across backend controllers:** `detectionController.js` marks `tcp connection flood`, `syn flood`, and `udp flood` as `Critical` and `icmp flood` as `High`, while `trafficController.js` (`getSeverity`, used during CSV sync) omits those checks and defaults them to `Medium`.
- **Zero-confidence coercion:** `detectionController.js` uses `confidence || (isAttack ? 0.95 : 0.99)` and `trafficController.js` uses `cols[hMap["confidence"]] || 0.95`, so a legitimate `0` (such as an `UNKNOWN` ML-error row) is silently replaced with `0.95` or `0.99` in MongoDB.
- **Benign flow downsampling in MongoDB:** `receiveLiveFlow` persists only ~15% of benign flows (`Math.random() < 0.15`), so MongoDB counts are biased toward attacks; **always use the daily CSV exports in `ids/Outputs/` for live evaluation** (Task 3).
