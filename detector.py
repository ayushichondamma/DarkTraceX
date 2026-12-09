import time
from collections import defaultdict, deque
from datetime import datetime

from app_backup import get_db_connection


# ============================================================
# DARKTRACE X - PORT SCAN DETECTOR
# ============================================================

# Detection settings
PORT_SCAN_THRESHOLD = 8
TIME_WINDOW = 10

# Stores:
# source_ip -> [(timestamp, destination_port), ...]
connection_history = defaultdict(deque)


# ============================================================
# LOG THREAT TO MYSQL
# ============================================================

def log_port_scan(source_ip, destination_ip, ports):

    connection = get_db_connection()

    if connection is None:
        print("Database connection failed.")
        return False

    cursor = connection.cursor()

    try:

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
            VALUES
            (
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s
            )
        """

        values = (
            "Port Scan",
            source_ip,
            destination_ip,
            "TCP",
            "HIGH",
            "ACTIVE",
            datetime.now()
        )

        cursor.execute(query, values)

        connection.commit()

        print("")
        print("=" * 60)
        print("DARKTRACE X - PORT SCAN DETECTED")
        print("=" * 60)
        print("Source IP       :", source_ip)
        print("Destination IP  :", destination_ip)
        print("Ports Detected  :", len(ports))
        print("Ports           :", sorted(ports))
        print("Severity        : HIGH")
        print("Status          : ACTIVE")
        print("Time            :", datetime.now())
        print("=" * 60)
        print("")

        return True

    except Exception as error:

        connection.rollback()

        print("Threat logging error:", error)

        return False

    finally:

        cursor.close()
        connection.close()


# ============================================================
# PORT SCAN ANALYSIS
# ============================================================

def analyze_connection(source_ip, destination_ip, destination_port):

    current_time = time.time()

    history = connection_history[source_ip]

    # --------------------------------------------------------
    # Add current connection
    # --------------------------------------------------------

    history.append(
        (
            current_time,
            destination_port
        )
    )

    # --------------------------------------------------------
    # Remove connections outside time window
    # --------------------------------------------------------

    while history:

        timestamp, port = history[0]

        if current_time - timestamp <= TIME_WINDOW:
            break

        history.popleft()

    # --------------------------------------------------------
    # Get unique destination ports
    # --------------------------------------------------------

    unique_ports = set()

    for timestamp, port in history:
        unique_ports.add(port)

    # --------------------------------------------------------
    # Detect port scan
    # --------------------------------------------------------

    if len(unique_ports) >= PORT_SCAN_THRESHOLD:

        print("")
        print("⚠️ PORT SCAN DETECTED")
        print("Source:", source_ip)
        print("Ports:", sorted(unique_ports))

        logged = log_port_scan(
            source_ip,
            destination_ip,
            unique_ports
        )

        # Clear history after detection
        history.clear()

        return logged

    return False


# ============================================================
# TEST MODE
# ============================================================

def simulate_port_scan():

    print("")
    print("=" * 60)
    print("DARKTRACE X - PORT SCAN TEST")
    print("=" * 60)
    print("")

    source_ip = "192.168.1.105"
    destination_ip = "192.168.1.100"

    test_ports = [
        21,
        22,
        23,
        25,
        53,
        80,
        110,
        135,
        139,
        443
    ]

    print("Simulating connections from:", source_ip)
    print("")

    for port in test_ports:

        print(
            "Connection:",
            source_ip,
            "->",
            destination_ip,
            ":",
            port
        )

        analyze_connection(
            source_ip,
            destination_ip,
            port
        )

        time.sleep(0.2)

    print("")
    print("Port scan simulation completed.")
    print("")


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    simulate_port_scan()