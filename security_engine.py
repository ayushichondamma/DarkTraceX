import random
import time
from datetime import datetime

from db import get_connection


# ============================================================
# DARKTRACE X - REAL-TIME SECURITY EVENT ENGINE
# ============================================================

ATTACK_TYPES = [
    {
        "type": "Brute Force Attack",
        "severity": "HIGH",
        "protocol": "TCP",
        "port": 22,
        "rule": "AUTH-BRUTE-001"
    },
    {
        "type": "SQL Injection",
        "severity": "CRITICAL",
        "protocol": "HTTP",
        "port": 80,
        "rule": "WEB-SQLI-001"
    },
    {
        "type": "Port Scan",
        "severity": "HIGH",
        "protocol": "TCP",
        "port": 445,
        "rule": "NET-SCAN-001"
    },
    {
        "type": "Suspicious Connection",
        "severity": "MEDIUM",
        "protocol": "TCP",
        "port": 443,
        "rule": "NET-CONN-001"
    },
    {
        "type": "ICMP Flood",
        "severity": "MEDIUM",
        "protocol": "ICMP",
        "port": 0,
        "rule": "NET-ICMP-001"
    },
    {
        "type": "DDoS Attack",
        "severity": "CRITICAL",
        "protocol": "TCP",
        "port": 443,
        "rule": "NET-DDOS-001"
    },
    {
        "type": "XSS Attempt",
        "severity": "HIGH",
        "protocol": "HTTP",
        "port": 80,
        "rule": "WEB-XSS-001"
    },
    {
        "type": "Command Injection",
        "severity": "CRITICAL",
        "protocol": "HTTP",
        "port": 80,
        "rule": "WEB-CMD-001"
    },
    {
        "type": "Authentication Failure",
        "severity": "LOW",
        "protocol": "TCP",
        "port": 22,
        "rule": "AUTH-FAIL-001"
    }
]


SOURCE_IPS = [
    "185.220.101.45",
    "45.155.205.233",
    "103.76.120.14",
    "91.240.118.172",
    "172.16.10.55",
    "192.168.1.45",
    "10.0.0.24"
]


DESTINATION_IPS = [
    "192.168.1.10",
    "192.168.1.20",
    "192.168.1.30",
    "10.0.0.10"
]


def generate_event():
    """
    Generate a realistic-looking security event.
    """

    attack = random.choice(ATTACK_TYPES)

    event = {
        "time_detected": datetime.now(),
        "threat_type": attack["type"],
        "severity": attack["severity"],
        "source_ip": random.choice(SOURCE_IPS),
        "destination_ip": random.choice(DESTINATION_IPS),
        "protocol": attack["protocol"],
        "port": attack["port"],
        "detection_rule": attack["rule"],
        "status": "DETECTED"
    }

    return event


def store_event(event):
    """
    Store security event inside threat_logs.
    """

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        query = """
        INSERT INTO threat_logs
        (
            time_detected,
            threat_type,
            severity,
            source_ip,
            destination_ip,
            protocol,
            port,
            status
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """

        values = (
            event["time_detected"],
            event["threat_type"],
            event["severity"],
            event["source_ip"],
            event["destination_ip"],
            event["protocol"],
            event["port"],
            event["status"]
        )

        cursor.execute(query, values)
        connection.commit()

        print(
            f"[DETECTED] "
            f"{event['severity']} | "
            f"{event['threat_type']} | "
            f"{event['source_ip']} -> "
            f"{event['destination_ip']}"
        )

    except Exception as error:
        print("Security event storage error:", error)

    finally:
        if cursor:
            cursor.close()

        if connection:
            connection.close()


def run_engine():
    """
    Continuously generate security events.
    """

    print("=" * 65)
    print(" DARKTRACE X - REAL-TIME SECURITY EVENT ENGINE")
    print("=" * 65)
    print("Status : ONLINE")
    print("Mode   : LAB / SIMULATION")
    print("Engine : ACTIVE")
    print("=" * 65)

    while True:

        event = generate_event()

        store_event(event)

        # Random interval to make the stream look more realistic
        delay = random.randint(3, 7)

        print(f"Next event in {delay} seconds...\n")

        time.sleep(delay)


if __name__ == "__main__":
    run_engine()