from functools import wraps

from flask import (
    Flask,
    render_template,
    jsonify,
    request,
    redirect,
    url_for,
    session
)

from config import Config

from db import (
    get_connection,
    initialize_auth_tables,
    create_user,
    authenticate_user,
    get_user_by_username,
    get_all_users,
    add_audit_log,
    get_audit_logs,
    get_threat_logs,
    get_devices,
    get_threat_statistics,
    get_mitigation_logs,
    add_mitigation_log,
    get_investigation_notes,
    add_investigation_note,
    get_threat_by_id
)
from intelligence.ip_intelligence import analyze_ip
from intelligence.threat_feed import enrich_threats, get_threat_feed
from intelligence.ip_intelligence import analyze_ip
from intelligence.threat_feed import enrich_threats, get_threat_feed
# --------------------------------------------------
# FLASK APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

app.config["SECRET_KEY"] = Config.SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Fix for local HTTP development
app.config["SESSION_COOKIE_SECURE"] = getattr(
    Config, "COOKIE_SECURE", False
)


# --------------------------------------------------
# HELPER FUNCTIONS
# --------------------------------------------------

def get_client_ip():
    return request.remote_addr or "Unknown"


def log_activity(action, details=""):
    if "user_id" in session:
        try:
            add_audit_log(
                username=session.get("username"),
                action=action,
                details=details,
                ip_address=get_client_ip(),
                user_id=session.get("user_id")
            )

        except Exception as error:
            print("AUDIT LOG ERROR:", error)

# --------------------------------------------------
# AUTHENTICATION DECORATORS
# --------------------------------------------------

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            return redirect(url_for("home"))

        return function(*args, **kwargs)

    return wrapper


def admin_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            return jsonify({
                "success": False,
                "message": "Authentication required"
            }), 401

        if session.get("role") != "Admin":
            return jsonify({
                "success": False,
                "message": "Admin access required"
            }), 403

        return function(*args, **kwargs)

    return wrapper


# --------------------------------------------------
# LOGIN PAGE
# --------------------------------------------------

@app.route("/", methods=["GET", "POST"])
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = authenticate_user(username, password)

        if user:

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            log_activity("LOGIN", "User logged in successfully")

            return redirect(url_for("dashboard"))

        return render_template(
            "login.html",
            error="Invalid username or password"
        )

    return render_template("login.html")


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout")
@login_required
def logout():

    log_activity("LOGOUT", "User logged out")

    session.clear()

    return redirect(url_for("home"))


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template(
        "dashboard.html",
        username=session.get("username"),
        role=session.get("role")
    )


# --------------------------------------------------
# INCIDENTS PAGE
# --------------------------------------------------

@app.route("/incidents")
@login_required
def incidents():

    threats = get_threat_logs() or []

    total_threats = len(threats)

    critical_threats = sum(
        1 for threat in threats
        if str(threat.get("severity", "")).upper() == "CRITICAL"
    )

    unresolved_threats = sum(
        1 for threat in threats
        if str(threat.get("status", "")).upper()
        not in ["RESOLVED", "MITIGATED", "BLOCKED"]
    )

    return render_template(
        "incidents.html",
        username=session.get("username"),
        role=session.get("role"),
        threats=threats,
        total_threats=total_threats,
        critical_threats=critical_threats,
        unresolved_threats=unresolved_threats
    )
# --------------------------------------------------
# THREAT INTELLIGENCE PAGE
# --------------------------------------------------
# --------------------------------------------------
# DIGITAL FORENSICS
# --------------------------------------------------

@app.route("/forensics")
@login_required
def forensics():

    evidence = get_threat_logs() or []

    critical = sum(1 for item in evidence if str(item.get("severity", "")).upper() == "CRITICAL")
    high = sum(1 for item in evidence if str(item.get("severity", "")).upper() == "HIGH")
    unique_ips = len(set(item.get("source_ip") for item in evidence if item.get("source_ip")))

    return render_template(
        "forensics.html",
        username=session.get("username"),
        role=session.get("role"),
        evidence=evidence,
        total=len(evidence),
        critical=critical,
        high=high,
        unique_ips=unique_ips
    )
@app.route("/threat-intelligence")
@login_required
def threat_intelligence():

    threats = get_threat_logs() or []

    enriched_threats = enrich_threats(threats)

    for threat in enriched_threats:
        threat["ip_intelligence"] = analyze_ip(
            threat.get("source_ip", ""),
            threat.get("severity", "MEDIUM"),
            threat.get("threat_type", "Unknown")
        )

    return render_template(
        "threat_intelligence.html",
        username=session.get("username"),
        role=session.get("role"),
        threats=enriched_threats,
        total_threats=len(enriched_threats)
    )
# --------------------------------------------------
# DASHBOARD API
# --------------------------------------------------

@app.route("/api/dashboard")
@login_required
def dashboard_api():

    try:

        threats = get_threat_logs()
        devices = get_devices()
        statistics = get_threat_statistics()
        mitigation_logs = get_mitigation_logs()

        active_threats = [
            threat for threat in threats
            if str(threat.get("status", "")).upper()
            not in ["MITIGATED", "CLOSED"]
        ]

        risk_score = 0

        for threat in active_threats:

            severity = str(
                threat.get("severity", "")
            ).upper()

            if severity == "CRITICAL":
                risk_score += 10

            elif severity == "HIGH":
                risk_score += 7

            elif severity == "MEDIUM":
                risk_score += 4

            elif severity == "LOW":
                risk_score += 1

        risk_score = min(risk_score, 100)

        return jsonify({

            "success": True,

            "devices": devices,

            "threats": threats,

            "active_threats": len(active_threats),

            "statistics": statistics,

            "risk_score": risk_score,

            "mitigation_logs": mitigation_logs

        })

    except Exception as error:

        print("DASHBOARD API ERROR:", error)

        return jsonify({
            "success": False,
            "message": "Unable to load dashboard data"
        }), 500


# --------------------------------------------------
# AI THREAT ANALYSIS API
# --------------------------------------------------

@app.route("/api/ai-analysis")
@login_required
def ai_analysis():

    try:

        threats = get_threat_logs()

        active_threats = [
            threat for threat in threats
            if str(threat.get("status", "")).upper()
            not in ["MITIGATED", "CLOSED"]
        ]

        critical = 0
        high = 0
        medium = 0
        low = 0

        for threat in active_threats:

            severity = str(
                threat.get("severity", "")
            ).upper()

            if severity == "CRITICAL":
                critical += 1

            elif severity == "HIGH":
                high += 1

            elif severity == "MEDIUM":
                medium += 1

            elif severity == "LOW":
                low += 1

        total = len(active_threats)

        if critical > 0:
            risk_level = "CRITICAL"
            recommendation = (
                "Immediate investigation and response required."
            )

        elif high > 0:
            risk_level = "HIGH"
            recommendation = (
                "Prioritize high-severity threats for investigation."
            )

        elif medium > 0:
            risk_level = "MEDIUM"
            recommendation = (
                "Monitor medium-severity threats."
            )

        else:
            risk_level = "LOW"
            recommendation = (
                "No major active threats detected."
            )

        return jsonify({

            "success": True,

            "total_active_threats": total,

            "critical": critical,

            "high": high,

            "medium": medium,

            "low": low,

            "risk_level": risk_level,

            "recommendation": recommendation

        })

    except Exception as error:

        print("AI ANALYSIS ERROR:", error)

        return jsonify({
            "success": False,
            "message": "AI analysis failed"
        }), 500


# --------------------------------------------------
# THREAT MITIGATION API
# ADMIN ACCESS ONLY
# --------------------------------------------------

@app.route("/api/mitigate", methods=["POST"])
@admin_required
def mitigate():

    try:

        data = request.get_json(silent=True) or {}

        threat_id = data.get("threat_id")

        if not threat_id:
            return jsonify({
                "success": False,
                "message": "Threat ID is required"
            }), 400

        threat = get_threat_by_id(threat_id)

        if not threat:
            return jsonify({
                "success": False,
                "message": "Threat not found"
            }), 404

        threat_type = threat.get(
            "threat_type", "Unknown"
        )

        source_ip = threat.get(
            "source_ip", "Unknown"
        )

        severity = threat.get(
            "severity", "HIGH"
        )

        add_mitigation_log(
            threat_type,
            source_ip,
            severity,
            "IP BLOCK SIMULATION",
            "SIMULATION"
        )

        log_activity(
            "MITIGATION SIMULATION",
            f"Threat ID: {threat_id}, Source IP: {source_ip}"
        )

        return jsonify({

            "success": True,

            "message": (
                "IP block simulation completed successfully."
            ),

            "mode": "SIMULATION",

            "threat_id": threat_id,

            "source_ip": source_ip,

            "action": "IP BLOCK SIMULATION"

        })

    except Exception as error:

        print("MITIGATION ERROR:", error)

        return jsonify({
            "success": False,
            "message": "Mitigation simulation failed"
        }), 500


# --------------------------------------------------
# ADMIN USER MANAGEMENT API
# --------------------------------------------------

@app.route("/api/admin/users", methods=["GET", "POST"])
@admin_required
def admin_users():

    # GET ALL USERS
    if request.method == "GET":

        try:

            users = get_all_users()

            return jsonify({
                "success": True,
                "users": users
            })

        except Exception as error:

            print("USER FETCH ERROR:", error)

            return jsonify({
                "success": False,
                "message": "Unable to retrieve users"
            }), 500

    # CREATE NEW USER
    if request.method == "POST":

        try:

            data = request.get_json(silent=True) or {}

            username = data.get(
                "username", ""
            ).strip()

            password = data.get("password", "")

            role = data.get("role", "Analyst")

            if not username or not password:

                return jsonify({
                    "success": False,
                    "message": "Username and password are required"
                }), 400

            if len(password) < 8:

                return jsonify({
                    "success": False,
                    "message": "Password must contain at least 8 characters"
                }), 400

            if role not in ["Admin", "Analyst"]:

                return jsonify({
                    "success": False,
                    "message": "Invalid user role"
                }), 400

            result = create_user(
                username,
                password,
                role
            )

            if not result:

                return jsonify({
                    "success": False,
                    "message": "Unable to create user. Username may already exist."
                }), 400

            log_activity(
                "USER CREATED",
                f"Created user: {username}, Role: {role}"
            )

            return jsonify({
                "success": True,
                "message": "User created successfully"
            }), 201

        except Exception as error:

            print("USER CREATION ERROR:", error)

            return jsonify({
                "success": False,
                "message": "User creation failed"
            }), 500


# --------------------------------------------------
# AUDIT LOG API
# ADMIN ACCESS ONLY
# --------------------------------------------------

@app.route("/api/admin/audit-logs")
@admin_required
def audit_logs():

    try:

        logs = get_audit_logs()

        return jsonify({
            "success": True,
            "audit_logs": logs
        })

    except Exception as error:

        print("AUDIT LOG ERROR:", error)

        return jsonify({
            "success": False,
            "message": "Unable to retrieve audit logs"
        }), 500


# --------------------------------------------------
# INVESTIGATION NOTES API
# --------------------------------------------------

@app.route("/api/investigations/<int:threat_id>", methods=["GET", "POST"])
@login_required
def investigations(threat_id):

    if request.method == "GET":

        try:

            notes = get_investigation_notes(threat_id)

            return jsonify({
                "success": True,
                "notes": notes
            })

        except Exception as error:

            print("INVESTIGATION FETCH ERROR:", error)

            return jsonify({
                "success": False,
                "message": "Unable to retrieve investigation notes"
            }), 500

    try:

        data = request.get_json(silent=True) or {}

        notes = data.get("investigation_notes", "").strip()

        if not notes:

            return jsonify({
                "success": False,
                "message": "Investigation notes cannot be empty"
            }), 400

        result = add_investigation_note(
            threat_id,
            session.get("username"),
            notes
        )

        if not result:

            return jsonify({
                "success": False,
                "message": "Unable to save investigation notes"
            }), 400

        log_activity(
            "INVESTIGATION NOTE ADDED",
            f"Threat ID: {threat_id}"
        )

        return jsonify({
            "success": True,
            "message": "Investigation notes saved successfully"
        })

    except Exception as error:

        print("INVESTIGATION SAVE ERROR:", error)

        return jsonify({
            "success": False,
            "message": "Unable to save investigation notes"
        }), 500

# --------------------------------------------------
# PDF INVESTIGATION REPORT
# --------------------------------------------------

@app.route("/api/investigation-report/<int:threat_id>")
@login_required
def download_investigation_report(threat_id):

    from flask import send_file
    from reports.investigation_pdf import generate_investigation_pdf

    try:
        threat = get_threat_by_id(threat_id)

        if not threat:
            return jsonify({
                "success": False,
                "message": "Threat not found"
            }), 404

        notes = get_investigation_notes(threat_id) or []
        all_mitigations = get_mitigation_logs() or []

        mitigations = [
            item for item in all_mitigations
            if item.get("source_ip") == threat.get("source_ip")
            and item.get("threat_type") == threat.get("threat_type")
        ]

        pdf_buffer = generate_investigation_pdf(
            threat,
            notes,
            mitigations,
            session.get("username", "Analyst")
        )

        log_activity(
            "INVESTIGATION PDF DOWNLOADED",
            f"Threat ID: {threat_id}"
        )

        return send_file(
            pdf_buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"DarkTraceX_Investigation_{threat_id}.pdf"
        )

    except Exception as error:
        print("PDF REPORT ERROR:", error)

        return jsonify({
            "success": False,
            "message": "Unable to generate PDF report"
        }), 500
# --------------------------------------------------
# ATTACK TIMELINE API
# --------------------------------------------------

@app.route("/api/attack-timeline")
@login_required
def attack_timeline():

    try:
        threats = get_threat_logs() or []

        threats = sorted(
            threats,
            key=lambda x: str(x.get("time_detected", "")),
            reverse=True
        )

        timeline = []

        for threat in threats:
            timeline.append({
                "time": str(threat.get("time_detected", "N/A")),
                "threat_type": threat.get("threat_type", "Unknown"),
                "source_ip": threat.get("source_ip", "N/A"),
                "destination_ip": threat.get("destination_ip", "N/A"),
                "protocol": threat.get("protocol", "N/A"),
                "severity": threat.get("severity", "N/A"),
                "status": threat.get("status", "N/A")
            })

        return jsonify({
            "success": True,
            "total_events": len(timeline),
            "timeline": timeline
        })

    except Exception as error:
        print("ATTACK TIMELINE ERROR:", error)

        return jsonify({
            "success": False,
            "message": "Unable to retrieve attack timeline"
        }), 500
# --------------------------------------------------
# REAL-TIME SECURITY ALERTS API
# --------------------------------------------------

@app.route("/api/alerts")
@login_required
def get_alerts():

    try:
        threats = get_threat_logs() or []

        alerts = []

        for threat in threats:

            severity = str(threat.get("severity", "")).upper()

            if severity in ["CRITICAL", "HIGH"]:

                alerts.append({
                    "time": str(threat.get("time_detected", "N/A")),
                    "threat_type": threat.get("threat_type"),
                    "source_ip": threat.get("source_ip"),
                    "severity": severity,
                    "status": threat.get("status")
                })

        return jsonify({
            "success": True,
            "total_alerts": len(alerts),
            "alerts": alerts
        })

    except Exception as error:

        print("ALERT ERROR:", error)

        return jsonify({
            "success": False,
            "message": "Unable to retrieve security alerts"
        }), 500
# --------------------------------------------------
# MITRE ATT&CK MAPPING API
# --------------------------------------------------

@app.route("/api/mitre-mapping")
@login_required
def mitre_mapping_api():

    try:
        from intelligence.mitre_mapping import enrich_with_mitre

        threats = get_threat_logs() or []

        mapped_threats = [
            enrich_with_mitre(threat)
            for threat in threats
        ]

        return jsonify({
            "success": True,
            "total_threats": len(mapped_threats),
            "mitre_mappings": mapped_threats
        })

    except Exception as error:

        print("MITRE MAPPING ERROR:", error)

        return jsonify({
            "success": False,
            "message": "Unable to retrieve MITRE mappings"
        }), 500
# --------------------------------------------------
# CRYPTO-MINING VISUALIZER APIs
# --------------------------------------------------
# --------------------------------------------------
# 3D THREAT VISUALIZER PAGE
# --------------------------------------------------

@app.route("/visualizer")
@login_required
def visualizer():

    return render_template(
        "visualizer.html",
        username=session.get("username"),
        role=session.get("role")
    )
@app.route("/api/crypto-mining/events")
@login_required
def crypto_mining_events():

    connection = None
    cursor = None

    try:
        connection = get_connection()

        if connection is None:
            return jsonify({
                "success": False,
                "message": "Database connection failed"
            }), 500

        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT *
            FROM threat_logs
            WHERE LOWER(threat_type) LIKE '%crypto%'
               OR LOWER(threat_type) LIKE '%mining%'
            ORDER BY time_detected DESC
            LIMIT 50
        """)

        events = cursor.fetchall()

        return jsonify({
            "success": True,
            "events": events
        })

    except Exception as error:
        print("CRYPTO EVENTS ERROR:", error)

        return jsonify({
            "success": False,
            "message": "Unable to retrieve crypto-mining events"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


@app.route("/api/crypto-mining/simulate", methods=["POST"])
@login_required
def simulate_crypto_mining():

    connection = None
    cursor = None

    try:
        connection = get_connection()

        if connection is None:
            return jsonify({
                "success": False,
                "message": "Database connection failed"
            }), 500

        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO threat_logs
            (
                source_ip,
                destination_ip,
                protocol,
                threat_type,
                severity,
                status
            )
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (
            "203.0.113.45",
            "10.0.0.25",
            "TCP",
            "Crypto Mining Activity",
            "HIGH",
            "Active"
        ))

        connection.commit()

        return jsonify({
            "success": True,
            "message": "Crypto-mining event simulated successfully",
            "event_id": cursor.lastrowid
        })

    except Exception as error:
        if connection:
            connection.rollback()

        print("CRYPTO SIMULATION ERROR:", error)

        return jsonify({
            "success": False,
            "message": "Unable to simulate crypto-mining event"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()
# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.route("/api/health")
def health():

    connection = None
    cursor = None

    database_status = "OFFLINE"

    try:
        connection = get_connection()

        if connection:
            cursor = connection.cursor()
            cursor.execute("SELECT 1")
            cursor.fetchone()
            database_status = "CONNECTED"

    except Exception as error:
        print("HEALTH CHECK ERROR:", error)

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()

    return jsonify({
        "status": "ONLINE",
        "service": "DarkTrace X",
        "backend": "ONLINE",
        "database": database_status,
        "application": "RUNNING",
        "monitoring": "ACTIVE"
    })
# --------------------------------------------------
# APPLICATION STARTUP
# --------------------------------------------------

if __name__ == "__main__":

    print("----------------------------------")
    print("       DARKTRACE X")
    print("----------------------------------")

    try:

        initialize_auth_tables()

        print("[SUCCESS] Authentication tables initialized")

    except Exception as error:

        print("[ERROR] Database initialization failed:", error)

    print("[INFO] Starting Flask server...")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
