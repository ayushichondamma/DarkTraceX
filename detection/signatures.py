import re

# ============================================================
# DARKTRACE X - SIGNATURE BASED THREAT DETECTION
# ============================================================

ATTACK_SIGNATURES = {

    "SQL INJECTION": [
        r"'\s*OR\s+1\s*=\s*1",
        r"UNION\s+SELECT",
        r"DROP\s+TABLE",
        r"INSERT\s+INTO",
        r"SELECT\s+.*FROM"
    ],

    "CROSS SITE SCRIPTING": [
        r"<script",
        r"javascript:",
        r"onerror\s*=",
        r"onload\s*="
    ],

    "DIRECTORY TRAVERSAL": [
        r"\.\./",
        r"\.\.\\",
        r"/etc/passwd",
        r"windows/system32"
    ],

    "COMMAND INJECTION": [
        r";\s*whoami",
        r";\s*cat\s+",
        r"\|\s*nc\s+",
        r"&&\s*ping"
    ],

    "SUSPICIOUS NETWORK ACTIVITY": [
        r"port\s+scanning",
        r"multiple\s+failed\s+login",
        r"brute\s+force",
        r"unauthorized\s+access"
    ]
}


def detect_signatures(input_data):

    if not isinstance(input_data, str):
        input_data = str(input_data)

    detected_threats = []

    for threat_type, patterns in ATTACK_SIGNATURES.items():

        for pattern in patterns:

            if re.search(pattern, input_data, re.IGNORECASE):

                detected_threats.append({
                    "threat_type": threat_type,
                    "matched_pattern": pattern,
                    "detection_method": "SIGNATURE BASED"
                })

                break

    return {
        "detected": len(detected_threats) > 0,
        "total_threats": len(detected_threats),
        "threats": detected_threats
    }