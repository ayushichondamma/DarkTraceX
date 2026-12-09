import re
from datetime import datetime

from app_backup import get_db_connection


# ============================================================
# DARKTRACE X - SQL INJECTION DETECTOR
# ============================================================

SQLI_PATTERNS = [
    r"'\s*OR\s*['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
    r"'\s*OR\s*['\"]?['\"]?\s*=\s*['\"]?",
    r"UNION\s+SELECT",
    r"SELECT\s+.*\s+FROM",
    r"INSERT\s+INTO",
    r"UPDATE\s+.*\s+SET",
    r"DELETE\s+FROM",
    r"DROP\s+TABLE",
    r"DROP\s+DATABASE",
    r"--",
    r"/\*.*\*/",
    r"xp_cmdshell",
    r"SLEEP\s*\(",
    r"BENCHMARK\s*\("
]


# ============================================================
# CHECK SQL INJECTION
# ============================================================

def detect_sql_injection(request_data):

    if not request_data:
        return False

    request_text = str(request_data)

    for pattern in SQLI_PATTERNS:

        if re.search(pattern, request_text, re.IGNORECASE):
            return True

    return False


# ============================================================
# LOG SQL INJECTION
# ============================================================

def log_sql_injection(
    source_ip,
    destination_ip,
    request_data
):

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
            "SQL Injection",
            source_ip,
            destination_ip,
            "HTTP",
            "CRITICAL",
            "ACTIVE",
            datetime.now()
        )

        cursor.execute(query, values)

        connection.commit()

        print("")
        print("=" * 60)
        print("DARKTRACE X - SQL INJECTION DETECTED")
        print("=" * 60)
        print("Source IP       :", source_ip)
        print("Destination IP  :", destination_ip)
        print("Protocol        : HTTP")
        print("Severity        : CRITICAL")
        print("Status          : ACTIVE")
        print("Request         :", request_data)
        print("Time            :", datetime.now())
        print("=" * 60)
        print("")

        return True

    except Exception as error:

        connection.rollback()

        print("SQL Injection logging error:", error)

        return False

    finally:

        cursor.close()
        connection.close()


# ============================================================
# ANALYZE REQUEST
# ============================================================

def analyze_request(
    source_ip,
    destination_ip,
    request_data
):

    detected = detect_sql_injection(request_data)

    if detected:

        return log_sql_injection(
            source_ip,
            destination_ip,
            request_data
        )

    return False


# ============================================================
# TEST MODE
# ============================================================

def simulate_sql_injection():

    print("")
    print("=" * 60)
    print("DARKTRACE X - SQL INJECTION TEST")
    print("=" * 60)
    print("")

    source_ip = "192.168.1.88"
    destination_ip = "192.168.1.100"

    test_requests = [
        "username=admin&password=' OR '1'='1",
        "id=1 UNION SELECT username,password FROM users",
        "id=1"
    ]

    for request in test_requests:

        print("Testing request:")
        print(request)
        print("")

        detected = analyze_request(
            source_ip,
            destination_ip,
            request
        )

        if detected:
            print("⚠️ SQL INJECTION DETECTED")
        else:
            print("✓ Request appears normal")

        print("-" * 60)


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    simulate_sql_injection()