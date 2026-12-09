# ============================================================
# DARKTRACE X - THREAT INTELLIGENCE FEED
# ============================================================

THREAT_FEED = {

    "Port Scan": {
        "category": "Network Reconnaissance",
        "attack_vector": "TCP port scanning",
        "impact": "Identifies open ports and exposed services.",
        "defense": "Restrict unnecessary ports and monitor repeated scans."
    },

    "Port Scanning": {
        "category": "Network Reconnaissance",
        "attack_vector": "TCP/UDP service enumeration",
        "impact": "Can reveal exposed network services.",
        "defense": "Close unused ports and strengthen firewall rules."
    },

    "Brute Force Attack": {
        "category": "Credential Attack",
        "attack_vector": "Repeated authentication attempts",
        "impact": "May result in unauthorized account access.",
        "defense": "Use strong passwords, MFA, lockout and rate limiting."
    },

    "ICMP Flood": {
        "category": "Denial of Service",
        "attack_vector": "High-volume ICMP traffic",
        "impact": "Can consume bandwidth and system resources.",
        "defense": "Apply ICMP rate limiting and traffic filtering."
    },

    "SQL Injection": {
        "category": "Web Application Attack",
        "attack_vector": "Malicious SQL input",
        "impact": "May expose, modify or delete database information.",
        "defense": "Use parameterized queries and strict input validation."
    },

    "DDoS Attack": {
        "category": "Distributed Denial of Service",
        "attack_vector": "Distributed high-volume traffic",
        "impact": "Can make network services unavailable.",
        "defense": "Use rate limiting, filtering and DDoS protection."
    },

    "Suspicious HTTP Request": {
        "category": "Web Traffic Anomaly",
        "attack_vector": "Abnormal HTTP request",
        "impact": "May indicate reconnaissance or web exploitation.",
        "defense": "Inspect requests and apply secure input filtering."
    },

    "Suspicious Connection": {
        "category": "Network Anomaly",
        "attack_vector": "Unexpected network communication",
        "impact": "May indicate unauthorized or malicious activity.",
        "defense": "Investigate source/destination and restrict unauthorized traffic."
    }
}


DEFAULT_THREAT = {
    "category": "Unknown",
    "attack_vector": "Unknown",
    "impact": "Insufficient information for impact assessment.",
    "defense": "Investigate the event and continue monitoring."
}



THREAT_FEED = {

    "Port Scan": {
        "category": "Network Reconnaissance",
        "attack_vector": "TCP port scanning",
        "impact": "Identifies open ports and exposed services.",
        "defense": "Restrict unnecessary ports and monitor repeated scans."
    },

    "Port Scanning": {
        "category": "Network Reconnaissance",
        "attack_vector": "TCP/UDP service enumeration",
        "impact": "Can reveal exposed network services.",
        "defense": "Close unused ports and strengthen firewall rules."
    },

    "Brute Force Attack": {
        "category": "Credential Attack",
        "attack_vector": "Repeated authentication attempts",
        "impact": "May result in unauthorized account access.",
        "defense": "Use strong passwords, MFA, lockout and rate limiting."
    },

    "ICMP Flood": {
        "category": "Denial of Service",
        "attack_vector": "High-volume ICMP traffic",
        "impact": "Can consume bandwidth and system resources.",
        "defense": "Apply ICMP rate limiting and traffic filtering."
    },

    "SQL Injection": {
        "category": "Web Application Attack",
        "attack_vector": "Malicious SQL input",
        "impact": "May expose, modify or delete database information.",
        "defense": "Use parameterized queries and strict input validation."
    },

    "DDoS Attack": {
        "category": "Distributed Denial of Service",
        "attack_vector": "Distributed high-volume traffic",
        "impact": "Can make network services unavailable.",
        "defense": "Use rate limiting, filtering and DDoS protection."
    },

    "Suspicious HTTP Request": {
        "category": "Web Traffic Anomaly",
        "attack_vector": "Abnormal HTTP request",
        "impact": "May indicate reconnaissance or web exploitation.",
        "defense": "Inspect requests and apply secure input filtering."
    },

    "Suspicious Connection": {
        "category": "Network Anomaly",
        "attack_vector": "Unexpected network communication",
        "impact": "May indicate unauthorized or malicious activity.",
        "defense": "Investigate source/destination and restrict unauthorized traffic."
    },

    "Crypto Mining Activity": {
        "category": "Cryptocurrency Mining Threat",
        "attack_vector": "Unauthorized use of system resources for cryptocurrency mining",
        "impact": "Can cause high CPU usage, performance degradation and increased resource consumption.",
        "defense": "Investigate unusual CPU usage, inspect running processes and isolate compromised systems."
    },

    "Crypto-Mining Worm": {
        "category": "Malware and Worm Propagation",
        "attack_vector": "Self-propagating malware with cryptocurrency mining activity",
        "impact": "Can spread across connected systems and consume computing resources.",
        "defense": "Isolate affected devices, scan for malware and restrict suspicious network communication."
    },

    "Simulated Worm Propagation": {
        "category": "Worm Propagation Simulation",
        "attack_vector": "Simulated lateral movement between network devices",
        "impact": "Demonstrates how malware could spread across connected systems.",
        "defense": "Monitor lateral movement, segment networks and apply endpoint protection."
    }
}
def get_threat_feed(threat_type):
    """
    Return threat-intelligence information for a threat type.
    """

    if not threat_type:
        return DEFAULT_THREAT.copy()

    return THREAT_FEED.get(
        str(threat_type).strip(),
        DEFAULT_THREAT
    ).copy()
def enrich_threat(threat):
    """
    Add threat-intelligence information to one threat record.
    """

    if not isinstance(threat, dict):
        return threat

    enriched = threat.copy()

    intelligence = get_threat_feed(
        enriched.get("threat_type")
    )

    enriched["intelligence"] = intelligence

    return enriched


def enrich_threats(threats):
    """
    Add threat intelligence to all threat records.
    """

    if not threats:
        return []

    return [
        enrich_threat(threat)
        for threat in threats
    ]