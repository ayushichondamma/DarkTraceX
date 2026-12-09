import ipaddress
from datetime import datetime


# ============================================================
# DARKTRACE X - IP THREAT INTELLIGENCE ENGINE
# ============================================================

SEVERITY_SCORES = {
    "LOW": 20,
    "MEDIUM": 45,
    "HIGH": 75,
    "CRITICAL": 95
}

# Genuine private network ranges
PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7")
]


def analyze_ip(ip_address, severity="MEDIUM", threat_type="Unknown"):

    try:
        ip = ipaddress.ip_address(str(ip_address).strip())

    except (ValueError, TypeError):
        return {
            "success": False,
            "message": "Invalid IP address"
        }

    severity = str(severity).upper()

    # --------------------------------------------------------
    # IP CLASSIFICATION
    # --------------------------------------------------------

    if ip.is_loopback:
        classification = "LOOPBACK"
        network_context = "Localhost address"

    elif any(
        ip.version == network.version and ip in network
        for network in PRIVATE_NETWORKS
    ):
        classification = "PRIVATE"
        network_context = "Internal private network address"

    elif ip.is_global:
        classification = "PUBLIC"
        network_context = "Globally routable IP address"

    else:
        classification = "SPECIAL"
        network_context = "Reserved or special-purpose address"

    # --------------------------------------------------------
    # RISK ANALYSIS
    # --------------------------------------------------------

    risk_score = SEVERITY_SCORES.get(severity, 20)

    if classification == "PUBLIC" and severity in ["HIGH", "CRITICAL"]:
        risk_score = min(risk_score + 5, 100)

    # --------------------------------------------------------
    # SECURITY RECOMMENDATIONS
    # --------------------------------------------------------

    if severity == "CRITICAL":
        recommendation = (
            "Immediate investigation required. "
            "Review the source IP and related security events."
        )

    elif severity == "HIGH":
        recommendation = (
            "Prioritize investigation and monitor "
            "related network activity."
        )

    elif severity == "MEDIUM":
        recommendation = (
            "Monitor activity and investigate repeated requests."
        )

    else:
        recommendation = (
            "Continue routine security monitoring."
        )

    # --------------------------------------------------------
    # FINAL INTELLIGENCE RESULT
    # --------------------------------------------------------

    return {
        "success": True,
        "ip_address": str(ip),
        "classification": classification,
        "network_context": network_context,
        "threat_type": threat_type,
        "severity": severity,
        "risk_score": risk_score,
        "recommendation": recommendation,
        "analysis_timestamp": datetime.now().isoformat(),
        "analysis_source": "DARKTRACE X LOCAL IP INTELLIGENCE ENGINE",
        "external_reputation_checked": False
    }