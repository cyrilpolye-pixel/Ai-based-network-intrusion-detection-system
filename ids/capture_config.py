# ============================================================
# AI-NIDS CAPTURE CONFIGURATION (loaded from phase2/config.json)
# ============================================================

import json
from pathlib import Path
import socket


CONFIG_PATH = Path(__file__).resolve().parent.parent / "phase2" / "config.json"

with open(CONFIG_PATH, "r", encoding="utf-8") as _cfg_file:
    CONFIG = json.load(_cfg_file)

_CAPTURE_CFG = CONFIG["capture"]
_ENDPOINTS_CFG = CONFIG["endpoints"]
_DETECTORS_CFG = CONFIG["detectors"]
_ML_CFG = CONFIG["ml_and_confidence"]


# ============================================================
# AUTOMATIC LOCAL IP DETECTION
# ============================================================

def get_local_ip():
    """
    Automatically determine the local IPv4 address used by
    this computer's active network connection.

    Works with normal Ethernet/LAN, Wi-Fi, and mobile
    hotspot connections.

    No actual network connection is made.
    """

    sock = socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM
    )

    try:

        # This causes Windows to select the IP address
        # associated with the active route.
        #
        # No data is actually sent to this address.
        sock.connect(
            ("8.8.8.8", 80)
        )

        local_ip = sock.getsockname()[0]

    except Exception:

        # Fallback if route detection fails.
        local_ip = socket.gethostbyname(
            socket.gethostname()
        )

    finally:

        sock.close()

    return local_ip


# Automatically detect the IP of this computer.
PC_IP = get_local_ip()


# ============================================================
# MONITORING MODE
# ============================================================

# True  = controlled PortScan testing
# False = normal application/network monitoring

PORTSCAN_TEST_MODE = bool(_CAPTURE_CFG["portscan_test_mode"])


# ============================================================
# IGNORED PORTS
# ============================================================

# Traffic involving these ports will NOT be processed
# as monitored network flows.

IGNORED_PORTS = set(_CAPTURE_CFG["ignored_ports"])


# ============================================================
# NORMAL APPLICATION MONITORING
# ============================================================

# Used when PORTSCAN_TEST_MODE = False.
#
# Example:
#
# MONITORED_PORTS = {3000, 5000}
#
# Keep empty during PortScan testing.

MONITORED_PORTS = set(_CAPTURE_CFG["monitored_ports"])


# ============================================================
# ML SERVICE & BACKEND ENDPOINTS
# ============================================================

ML_API_URL = _ENDPOINTS_CFG["ml_api_url"]
ML_API_TIMEOUT = float(_ENDPOINTS_CFG["ml_api_timeout_seconds"])

BACKEND_ATTACK_URL = _ENDPOINTS_CFG["backend_attack_url"]
BACKEND_DETECTION_URL = _ENDPOINTS_CFG["backend_portscan_url"]
BACKEND_FLOW_URL = _ENDPOINTS_CFG["backend_flow_url"]
BACKEND_TIMEOUT = float(_ENDPOINTS_CFG["backend_timeout_seconds"])


# ============================================================
# FLOW SETTINGS
# ============================================================

# A flow is processed after no new packet is seen
# for this number of seconds.

FLOW_TIMEOUT = float(_CAPTURE_CFG["flow_timeout_seconds"])
FLOW_EXPIRATION_POLL_INTERVAL = float(_CAPTURE_CFG["flow_expiration_poll_interval_seconds"])
BEHAVIORAL_CLEANUP_INTERVAL = float(_CAPTURE_CFG["behavioral_cleanup_interval_seconds"])
ACTIVE_IDLE_THRESHOLD = float(_CAPTURE_CFG["active_idle_threshold_seconds"])


# ============================================================
# BEHAVIORAL ATTACK DETECTION THRESHOLDS
# ============================================================

# 1. PortScan
PORTSCAN_PORT_THRESHOLD = int(_DETECTORS_CFG["portscan"]["port_threshold"])
PORTSCAN_WINDOW = float(_DETECTORS_CFG["portscan"]["window_seconds"])

# 2. BruteForce (rapid attempts to authentication or service ports)
BRUTEFORCE_THRESHOLD = int(_DETECTORS_CFG["bruteforce"]["threshold"])
BRUTEFORCE_WINDOW = float(_DETECTORS_CFG["bruteforce"]["window_seconds"])
AUTH_SERVICE_PORTS = set(_DETECTORS_CFG["bruteforce"]["auth_service_ports"])
BRUTEFORCE_LOGIN_KEYWORDS = tuple(
    kw.encode("utf-8") for kw in _DETECTORS_CFG["bruteforce"]["login_payload_keywords"]
)

# 3. HTTP DoS (high-frequency HTTP request bursts)
HTTP_DOS_THRESHOLD = int(_DETECTORS_CFG["http_dos"]["threshold"])
HTTP_DOS_WINDOW = float(_DETECTORS_CFG["http_dos"]["window_seconds"])
HTTP_PORTS = set(_DETECTORS_CFG["http_dos"]["http_ports"])
HTTP_DOS_FALLBACK_PORTS = set(_DETECTORS_CFG["http_dos"]["fallback_http_ports"])
HTTP_DOS_METHODS = tuple(
    m.encode("utf-8") for m in _DETECTORS_CFG["http_dos"]["http_methods"]
)

# 4. TCP Connection Flood (SYN Flood targeting single port)
TCP_SYN_FLOOD_THRESHOLD = int(_DETECTORS_CFG["tcp_syn_flood"]["threshold"])
TCP_SYN_FLOOD_WINDOW = float(_DETECTORS_CFG["tcp_syn_flood"]["window_seconds"])

# 5. UDP Flood (high volumetric datagram flood)
UDP_FLOOD_THRESHOLD = int(_DETECTORS_CFG["udp_flood"]["threshold"])
UDP_FLOOD_WINDOW = float(_DETECTORS_CFG["udp_flood"]["window_seconds"])

# 6. ICMP Flood (Ping of death / echo request flood)
ICMP_FLOOD_THRESHOLD = int(_DETECTORS_CFG["icmp_flood"]["threshold"])
ICMP_FLOOD_WINDOW = float(_DETECTORS_CFG["icmp_flood"]["window_seconds"])
ICMP_ECHO_REQUEST_TYPE = int(_DETECTORS_CFG["icmp_flood"]["icmp_echo_request_type"])

# Behavioral override confidence
BEHAVIORAL_CONFIDENCE = float(_ML_CFG["behavioral_confidence"])


# ============================================================
# OUTPUT
# ============================================================

OUTPUT_FILE = _CAPTURE_CFG["output_file"]
OUTPUT_DIR_NAME = _CAPTURE_CFG["output_dir"]


# ============================================================
# STARTUP INFORMATION
# ============================================================

print(
    f"[AI-NIDS] Automatically detected local IP: {PC_IP}"
)












