# DARKTRACE X - MITRE ATT&CK MAPPING

MITRE_MAPPING = {
    "SQL Injection": {
        "tactic": "Initial Access",
        "technique_id": "T1190",
        "technique": "Exploit Public-Facing Application"
    },

    "Brute Force Attack": {
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique": "Brute Force"
    },

    "Port Scan": {
        "tactic": "Reconnaissance",
        "technique_id": "T1595",
        "technique": "Active Scanning"
    },

    "Port Scanning": {
        "tactic": "Reconnaissance",
        "technique_id": "T1595",
        "technique": "Active Scanning"
    },

    "DDoS Attack": {
        "tactic": "Impact",
        "technique_id": "T1498",
        "technique": "Network Denial of Service"
    },

    "ICMP Flood": {
        "tactic": "Impact",
        "technique_id": "T1498",
        "technique": "Network Denial of Service"
    },

    "Suspicious HTTP Request": {
        "tactic": "Initial Access",
        "technique_id": "T1190",
        "technique": "Exploit Public-Facing Application"
    },
    "Crypto Mining Activity": {
        "tactic": "Impact",
        "technique_id": "T1496",
        "technique": "Resource Hijacking"
    },

    "Crypto-Mining Worm": {
        "tactic": "Execution",
        "technique_id": "T1059",
        "technique": "Command and Scripting Interpreter"
    },

    "Simulated Worm Propagation": {
        "tactic": "Lateral Movement",
        "technique_id": "T1021",
        "technique": "Remote Services"
    }
}


def map_threat_to_mitre(threat_type):

    return MITRE_MAPPING.get(
        threat_type,
        {
            "tactic": "Unclassified",
            "technique_id": "N/A",
            "technique": "No mapping available"
        }
    )


def enrich_with_mitre(threat):

    result = dict(threat)

    mapping = map_threat_to_mitre(
        threat.get("threat_type", "")
    )

    result["mitre_tactic"] = mapping["tactic"]
    result["mitre_technique_id"] = mapping["technique_id"]
    result["mitre_technique"] = mapping["technique"]

    return result