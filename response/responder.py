from db import add_mitigation_log
from datetime import datetime


# ============================================================
# DARKTRACE X - AUTOMATED THREAT RESPONSE ENGINE
# ============================================================

RESPONSE_POLICIES = {
    "CRITICAL": {
        "action": "IP BLOCK SIMULATION",
        "priority": "IMMEDIATE",
        "message": "Critical threat detected. Simulated IP blocking initiated."
    },
    "HIGH": {
        "action": "IP BLOCK SIMULATION",
        "priority": "HIGH",
        "message": "High severity threat detected. Simulated containment initiated."
    },
    "MEDIUM": {
        "action": "ENHANCED MONITORING",
        "priority": "MEDIUM",
        "message": "Suspicious activity detected. Enhanced monitoring enabled."
    },
    "LOW": {
        "action": "LOG AND MONITOR",
        "priority": "LOW",
        "message": "Low severity event recorded for monitoring."
    }
}


def respond_to_threat(threat):

    # Validate input
    if not isinstance(threat, dict):
        return {
            "success": False,
            "message": "Invalid threat data."
        }

    threat_type = threat.get("threat_type", "Unknown Threat")
    source_ip = threat.get("source_ip", "Unknown")

    severity = str(
        threat.get("severity", "LOW")
    ).strip().upper()

    # Select response policy
    policy = RESPONSE_POLICIES.get(
        severity,
        RESPONSE_POLICIES["LOW"]
    )

    action = policy["action"]

    # Generate response record
    response_record = {
        "threat_type": threat_type,
        "source_ip": source_ip,
        "severity": severity,
        "action": action,
        "priority": policy["priority"],
        "mode": "SIMULATION",
        "message": policy["message"],
        "timestamp": datetime.now().isoformat(),
        "firewall_modified": False
    }

    # Save response to database
    try:
        saved = add_mitigation_log(
            threat_type=threat_type,
            source_ip=source_ip,
            severity=severity,
            action=action,
            mode="SIMULATION"
        )

    except Exception as error:
        return {
            "success": False,
            **response_record,
            "message": "Database logging failed: " + str(error)
        }

    if not saved:
        return {
            "success": False,
            **response_record,
            "message": "Response generated but could not be saved."
        }

    return {
        "success": True,
        **response_record
    }


# ============================================================
# RESPONSE ENGINE HEALTH CHECK
# ============================================================

def get_response_engine_status():

    return {
        "status": "ONLINE",
        "engine": "DARKTRACE X RESPONSE ENGINE",
        "supported_severities": list(RESPONSE_POLICIES.keys()),
        "response_mode": "SIMULATION",
        "actual_firewall_changes": False
    }