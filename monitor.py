import time
import random
from datetime import datetime

from db import get_connection


THREATS = [
    {
        "type": "Port Scan",
        "source": "192.168.1.105",
        "destination": "192.168.1.100",
        "protocol": "TCP",
        "severity": "HIGH"
    },
    {
        "type": "Brute Force Attack",
        "source": "10.0.0.42",
        "destination": "192.168.1.30",
        "protocol": "TCP",
        "severity": "CRITICAL"
    },
    {
        "type": "SQL Injection",
        "source": "192.168.1.88",
        "destination": "192.168.1.100",
        "protocol": "HTTP",
        "severity": "CRITICAL"
    },
    {
        "type": "ICMP Flood",
        "source": "192.168.1.77",
        "destination": "192.168.1.10",
        "protocol": "ICMP",
        "severity": "HIGH"
    },
    {
        "type": "Suspicious HTTP Request",
        "source": "10.0.0.42",
        "destination": "192.168.1.30",
        "protocol": "HTTP",
        "severity": "LOW"
    }
]


def log_threat(threat):

    connection = get_connection()

    if connection is None:
        print("Database connection failed.")
        return

    cursor = connection.cursor()

    query = """
    INSERT INTO threat_logs
    (
        threat_type,
        source_ip,
        destination_ip,
        protocol,
        severity,
        status,
        time_detected
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s)
    """

    values = (
        threat["type"],
        threat["source"],
        threat["destination"],
        threat["protocol"],
        threat["severity"],
        "DETECTED",
        datetime.now()
    )

    cursor.execute(query, values)
    connection.commit()

    cursor.close()
    connection.close()

    print("✓ Threat stored in MySQL")


def monitor():

    print("=" * 50)
    print("      DARKTRACE X - REAL-TIME MONITOR")
    print("=" * 50)
    print("Monitoring started...")
    print("Press CTRL + C to stop.")
    print()

    try:

        while True:

            threat = random.choice(THREATS)

            print("-" * 50)
            print("⚠️ THREAT DETECTED")
            print("Threat Type :", threat["type"])
            print("Source IP   :", threat["source"])
            print("Target IP   :", threat["destination"])
            print("Protocol    :", threat["protocol"])
            print("Severity    :", threat["severity"])
            print(
                "Time        :",
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            )

            log_threat(threat)

            print("✓ Event processed")
            print()

            time.sleep(5)

    except KeyboardInterrupt:

        print()
        print("Monitoring stopped.")


if __name__ == "__main__":
    monitor()