import mysql.connector
from mysql.connector import Error
from werkzeug.security import generate_password_hash, check_password_hash

from config import Config


# ============================================================
# DATABASE CONNECTION
# ============================================================

def get_connection():
    try:
        from config import Config

        connection = mysql.connector.connect(
            host=Config.MYSQL_HOST,
            user=Config.MYSQL_USER,
            password=Config.MYSQL_PASSWORD,
            database=Config.MYSQL_DATABASE,
            port=Config.MYSQL_PORT
        )

        if connection.is_connected():
            return connection

    except Error as e:
        print("MySQL connection error:", e)

    return None

# ============================================================
# GET THREAT LOGS
# ============================================================

def get_threat_logs():

    connection = get_connection()

    if connection is None:
        return []

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT *
            FROM threat_logs
            ORDER BY time_detected DESC
        """)

        return cursor.fetchall()

    except Error as e:
        print("Error fetching threat logs:", e)
        return []

    finally:
        if cursor:
            cursor.close()

        if connection.is_connected():
            connection.close()


# ============================================================
# GET DEVICES
# ============================================================

def get_devices():

    connection = get_connection()

    if connection is None:
        return []

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT *
            FROM devices
            ORDER BY id ASC
        """)

        return cursor.fetchall()

    except Error as e:
        print("Error fetching devices:", e)
        return []

    finally:
        if cursor:
            cursor.close()

        if connection.is_connected():
            connection.close()


# ============================================================
# GET THREAT STATISTICS
# ============================================================

def get_threat_statistics():

    connection = get_connection()

    if connection is None:
        return []

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                threat_type,
                COUNT(*) AS total
            FROM threat_logs
            GROUP BY threat_type
            ORDER BY total DESC
        """)

        return cursor.fetchall()

    except Error as e:
        print("Error fetching threat statistics:", e)
        return []

    finally:
        if cursor:
            cursor.close()

        if connection.is_connected():
            connection.close()


# ============================================================
# GET MITIGATION LOGS
# ============================================================

def get_mitigation_logs():

    connection = get_connection()

    if connection is None:
        return []

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT *
            FROM mitigation_logs
            ORDER BY time_executed DESC
        """)

        return cursor.fetchall()

    except Error as e:
        print("Error fetching mitigation logs:", e)
        return []

    finally:
        if cursor:
            cursor.close()

        if connection.is_connected():
            connection.close()


# ============================================================
# ADD MITIGATION LOG AND UPDATE THREAT STATUS
# ============================================================

def add_mitigation_log(
    threat_type,
    source_ip,
    severity,
    action="IP BLOCK SIMULATION",
    mode="SIMULATION",
    threat_id=None
):

    connection = get_connection()

    if connection is None:
        return False

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO mitigation_logs
            (
                threat_type,
                source_ip,
                severity,
                action,
                mode,
                message,
                time_executed
            )
            VALUES (%s, %s, %s, %s, %s, %s, NOW())
        """, (
            threat_type,
            source_ip,
            severity,
            action,
            mode,
            "Mitigation action executed successfully."
        ))

        if threat_id is not None:

            cursor.execute("""
                UPDATE threat_logs
                SET status = 'MITIGATED'
                WHERE id = %s
            """, (threat_id,))

            if cursor.rowcount == 0:
                connection.rollback()
                return False

        connection.commit()
        return True

    except Error as e:
        connection.rollback()
        print("Error recording mitigation:", e)
        return False

    finally:
        if cursor:
            cursor.close()

        if connection.is_connected():
            connection.close()


# ============================================================
# GET INVESTIGATION NOTES
# ============================================================

def get_investigation_notes(threat_id):

    connection = get_connection()

    if connection is None:
        return []

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT *
            FROM incident_investigations
            WHERE threat_id = %s
            ORDER BY created_at DESC
        """, (threat_id,))

        return cursor.fetchall()

    except Error as e:
        print("Investigation fetch error:", e)
        return []

    finally:
        if cursor:
            cursor.close()

        if connection.is_connected():
            connection.close()


# ============================================================
# ADD INVESTIGATION NOTE
# ============================================================

def add_investigation_note(threat_id, analyst_name, notes):

    connection = get_connection()

    if connection is None:
        return False

    cursor = None

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT id
            FROM threat_logs
            WHERE id = %s
        """, (threat_id,))

        if cursor.fetchone() is None:
            return False

        cursor.execute("""
            INSERT INTO incident_investigations
            (threat_id, analyst_name, investigation_notes)
            VALUES (%s, %s, %s)
        """, (threat_id, analyst_name, notes))

        connection.commit()
        return True

    except Error as e:
        connection.rollback()
        print("Investigation insert error:", e)
        return False

    finally:
        if cursor:
            cursor.close()

        if connection.is_connected():
            connection.close()


# ============================================================
# GET THREAT BY ID
# ============================================================

def get_threat_by_id(threat_id):

    connection = get_connection()

    if connection is None:
        return None

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT *
            FROM threat_logs
            WHERE id = %s
        """, (threat_id,))

        return cursor.fetchone()

    except Error as e:
        print("Error fetching threat by ID:", e)
        return None

    finally:
        if cursor:
            cursor.close()

        if connection.is_connected():
            connection.close()
