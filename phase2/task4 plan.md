# Task 4 Plan: Attack Simulation Safety Checks

## Goal
Ensure every attack simulation script in `ids/attack/` **only targets the private test network IP specified by the user**, and **refuses to run against any public IP address** (or invalid/ambiguous target).

## Scope & Rules
- Restrict changes to `ids/attack/` scripts (plus a tiny shared helper module in `ids/attack/` or `phase2/` — keep it inside `ids/attack/` so scripts run standalone from `ids/attack/`).
- **Do not** run any attack script against a public IP or real network during verification — test only with dry-run / unit checks of the validation helper (and loopback/RFC1918 unit cases).
- Note: Do **not** alter attack traffic parameters (counts, delays, ports) in Task 4 unless the user specifically asks (we should flag the Windows `ping` speed issue below so the user decides!).

## Verified Repository Facts (all 7 files in `ids/attack/`)

| Script | Current Target Variable & Value | Protocol / Action | Notes |
|---|---|---|---|
| `ids/attack/portscan_test.py` | `TARGET_IP = "172.16.12.190"` (`#TARGET_IP = "192.168.43.31"` commented) | TCP `connect_ex` ports `1..20`, delay `0.05`s | No CLI args |
| `ids/attack/bruteforce_test.py` | `PC_IP = "172.16.12.190"` (`#TARGET_IP = "192.168.43.31"` commented) | HTTP `POST /login`, `30` attempts, delay `0.15`s | Uses `PC_IP`, not `TARGET_IP` |
| `ids/attack/http_dos_test.py` | `TARGET_IP = "172.16.12.190"` | HTTP `GET /`, `40` requests, delay `0.05`s | No CLI args |
| `ids/attack/tcp_flood_test.py` | `TARGET_IP = "172.16.12.190"` | TCP `connect_ex` port `8080`, `45` SYNs, delay `0.03`s | Comment says "within 5 seconds" (config window is `3.0`s) |
| `ids/attack/udp_flood_test.py` | `TARGET_IP = "172.16.12.190"` | UDP port `9999`, `50` datagrams, delay `0.02`s | Comment says "within 5 seconds" (config window is `3.0`s) |
| `ids/attack/icmp_flood_test.py` | `TARGET_IP = "172.16.12.190"` | `subprocess` `ping` (`-n 30 -w 500` on Windows, `-c 30 -i 0.1` on Linux) | **Important caveat:** Windows `ping` sends ~1 echo/sec, so 30 pings takes ~30s and may **not** exceed `ICMP_FLOOD_THRESHOLD = 20 / 3.0s`! Flag to user. |
| `ids/attack/bruteforce_server.py` | `HOST = "0.0.0.0"`, `PORT = 8080` | Flask test server (receiver, not attacker) | Does not target a remote IP; optionally leave as-is or note bind address. |

## Design of Shared Safety Guard (`ids/attack/target_guard.py`)
Create one small stdlib-only helper (`ipaddress`, `socket`, `argparse`, `sys`, `json`) used by all 6 attack scripts:
1. **Resolve target IP** in strict priority:
   - Explicit `--target <ip>` CLI argument (preferred, reproducible), **or**
   - Fallback to script's configured default `TARGET_IP` / `PC_IP` (or `allowed_target_ip` from `phase2/config.json` once user specifies it).
2. **Resolve hostnames safely** (if non-literal input is given):
   - Use `socket.getaddrinfo(host, None, family=socket.AF_INET)` and validate **every** returned IPv4 address.
   - If resolution fails or returns no IPv4 addresses, **refuse and exit non-zero**.
3. **Strict private-network checks (`ipaddress.ip_address`):**
   - Reject **all** non-private / public addresses (`not addr.is_private` or `addr.is_global`).
   - Also reject multicast (`is_multicast`), unspecified (`0.0.0.0`, `is_unspecified`), broadcast (`255.255.255.255`), and link-local (`169.254.0.0/16`).
   - Because the user switches between **different mobile hotspots** (changing the PC's private IP each time), default mode allows RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and loopback (`127.0.0.0/8`) while **always refusing public IPs**.
   - Support an **optional** `allowed_test_networks` allowlist in `phase2/config.json` (empty by default for hotspot flexibility; if populated, e.g., `["192.168.43.0/24"]`, also refuses private IPs outside that list).
   - Always print the validated target IP before running so the user can visually confirm they targeted the right hotspot device.
4. **Clear failure message & exit code:**
   - Print `[SAFETY BLOCK] Refusing to run: target '<target>' ...` to `stderr` and `sys.exit(2)` before creating any socket or sending any packet / HTTP request / ping subprocess.
5. **Command-line consistency across all 6 attack scripts:**
   - Support `--target <ip>` (optional if user sets default, or required if preferred).
   - Call `target_ip = validate_target(...)` **before** any socket/request/subprocess code executes.
   - Note: `icmp_flood_test.py` must pass the validated literal IPv4 string (`str(addr)`) to `ping` — never an unvalidated hostname or shell string (`shell=False`, already used).

## Implementation Steps
1. Wait for user's allowed private test IP / subnet(s) in `phase2/user action.md`.
2. Add optional `"safety": { "allowed_test_networks": [...], "require_allowlist": true }` block to `phase2/config.json` (only when executing Task 4; keep default strictly non-public).
3. Create `ids/attack/target_guard.py`.
4. Update all 6 attack scripts (`portscan_test.py`, `bruteforce_test.py`, `http_dos_test.py`, `tcp_flood_test.py`, `udp_flood_test.py`, `icmp_flood_test.py`) to call `validate_target(...)` right at startup.
5. Leave `bruteforce_server.py` untouched (document in `phase2/SETTINGS.md` / `README.md` that it is the passive Flask receiver binding `0.0.0.0:8080`, or bind to target IP only if user requests).

## Verification Plan
- Run a safe unit test (no network packets sent!) verifying `target_guard.validate_target(...)`:
  - **Blocks** public IPs (`8.8.8.8`, `1.1.1.1`, `93.184.216.34`).
  - **Blocks** broadcast/unspecified/multicast/link-local (`0.0.0.0`, `255.255.255.255`, `224.0.0.1`, `169.254.1.1`).
  - **Blocks** invalid strings (`not-an-ip`, `8.8.8.8;whoami`).
  - **Blocks** RFC1918 IPs outside the user's configured allowlist (when `require_allowlist = true`).
  - **Allows** the exact user-specified private IP/subnet.
- Run each of the 6 scripts with `--target 8.8.8.8` and confirm each exits immediately with code `2` and `[SAFETY BLOCK]` before opening any connection.

## Decisions Confirmed by User
- **Dynamic hotspot IPs:** Because the user connects the PC through different mobile hotspots (IP changes across sessions), allow RFC1918 private networks + loopback by default via `--target <ip>`, **always block all public/non-private IPs**, and support an optional `allowed_test_networks` lock in `phase2/config.json`.
- **Optional open item:** `ids/attack/icmp_flood_test.py` on Windows uses `ping -n 30 -w 500` (~1 packet/s), which is slower than `ICMP_FLOOD_THRESHOLD = 20 / 3.0s`. Confirm whether to keep as-is or discuss a faster controlled sender for ICMP testing.
