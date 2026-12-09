from detection.signatures import detect_signatures
from intelligence.ip_intelligence import analyze_ip


# ============================================================
# SEVERITY CLASSIFICATION
# ============================================================

SEVERITY_LEVELS = {
    "SQL INJECTION": "CRITICAL",
    "COMMAND INJECTION": "CRITICAL",
    "CROSS SITE SCRIPTING": "HIGH",
    "DIRECTORY TRAVERSAL": "HIGH",
    "SUSPICIOUS NETWORK ACTIVITY": "HIGH",
    "ML ANOMALY": "HIGH"
}

SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4
}


# ============================================================
# MITRE ATT&CK MAPPING
# ============================================================

MITRE_MAPPING = {
    "SQL INJECTION": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access"
    },
    "COMMAND INJECTION": {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution"
    },
    "CROSS SITE SCRIPTING": {
        "technique_id": "T1189",
        "technique_name": "Drive-by Compromise",
        "tactic": "Initial Access"
    },
    "DIRECTORY TRAVERSAL": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access"
    },
    "SUSPICIOUS NETWORK ACTIVITY": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery"
    },
    "ML ANOMALY": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery"
    }
}


# ============================================================
# MAIN HYBRID DETECTION FUNCTION
# ============================================================

def analyze_activity(input_data, network_features=None, ml_detector=None, source_ip=None):

    # 1. Signature detection
    signature_result = detect_signatures(input_data)

    detected_threats = []

    for threat in signature_result["threats"]:

        threat_type = threat["threat_type"]

        detected_threats.append({
            "threat_type": threat_type,
            "severity": SEVERITY_LEVELS.get(threat_type, "MEDIUM"),
            "detection_method": "SIGNATURE BASED",
            "matched_pattern": threat["matched_pattern"],
            "mitre_attack": MITRE_MAPPING.get(threat_type, {})
        })

    # 2. Machine learning detection
    ml_result = None

    if network_features is not None and ml_detector is not None:

        ml_result = ml_detector.predict(network_features)

        if ml_result.get("success") and ml_result.get("anomaly_detected"):

            detected_threats.append({
                "threat_type": "ML ANOMALY",
                "severity": "HIGH",
                "detection_method": "MACHINE LEARNING",
                "matched_pattern": "Unusual network activity",
                "mitre_attack": MITRE_MAPPING["ML ANOMALY"]
            })

    # 3. Calculate overall severity
    if detected_threats:

        highest_severity = max(
            [threat["severity"] for threat in detected_threats],
            key=lambda level: SEVERITY_RANK[level]
        )

        status = "THREAT DETECTED"

    else:

        highest_severity = "LOW"
        status = "NORMAL"

    # 4. IP intelligence
    ip_intelligence = None

    if source_ip:

        ip_intelligence = analyze_ip(
            source_ip,
            severity=highest_severity,
            threat_type=(
                detected_threats[0]["threat_type"]
                if detected_threats
                else "NORMAL ACTIVITY"
            )
        )

    # 5. Explanation
    if detected_threats:

        explanation = (
            "Suspicious activity identified by the "
            "DarkTrace X hybrid detection engine."
        )

    else:

        explanation = (
            "No known suspicious pattern was detected."
        )

    # 6. Final output
    return {
        "status": status,
        "severity": highest_severity,
        "total_threats": len(detected_threats),
        "threats": detected_threats,
        "signature_detection": signature_result,
        "ml_detection": ml_result,
        "ip_intelligence": ip_intelligence,
        "explanation": explanation
    }